pragma Ada_2022;

with LZ4;
with System;
with System.Storage_Elements; use System.Storage_Elements;
with Ada.Text_IO;             use Ada.Text_IO;

with OpenSSL_CCM;

with GNATCOLL.Mmap;

package body Scanner is
   package Mmap renames GNATCOLL.Mmap;
   use Mmap;

   Stats_Blocks_Scanned   : Unsigned_64 := 0;
   Stats_LZ4_Decompressed : Unsigned_64 := 0;
   Stats_Valid_DNodes     : Unsigned_64 := 0;
   Stats_Plain_Files      : Unsigned_64 := 0;
   Stats_Embedded_BPs     : Unsigned_64 := 0;
   Stats_Crypto_Attempts  : Unsigned_64 := 0;

   Short_Exit : Boolean := False;

   type Logical_Block_Bytes is
     array (0 .. Logical_Block_Size - 1) of Unsigned_8
   with Convention => C;

   DNode_Array_Decompression_Buffer : Logical_Block_Bytes
   with Convention => C, Alignment => 8;

   type Pad2_Array is array (0 .. 2) of Unsigned_8;
   type Pad3_Array is array (0 .. 3) of Unsigned_64;
   subtype Blkptr_Array is Byte_Array (0 .. 127);
   subtype Leftovers_Array is Byte_Array (0 .. 63);

   type DNode_Physical is record
      Node_Type,
      Indirect_Block_Shift,
      N_Levels,
      N_Block_Pointer,
      Bonus_Type,
      Checksum,
      Compress,
      Flags                                 : Unsigned_8;
      Data_Block_Size_Sectors, Bonus_Length : Unsigned_16;
      Extra_Slots                           : Unsigned_8;
      Pad_2                                 : Pad2_Array;
      Max_Block_ID                          : Unsigned_64;
      Used                                  : Unsigned_64;
      Pad_3                                 : Pad3_Array;
      Blkptr_0                              : Blkptr_Array;
      Blkptr_1                              : Blkptr_Array;
      Blkptr_2                              : Blkptr_Array;
      Leftovers                             : Leftovers_Array;
   end record
   with Convention => C, Size => 512 * 8;

   function Hex (Byte : Interfaces.Unsigned_8) return String is
      Hex_Chars   :
        constant array (Interfaces.Unsigned_8 range 0 .. 15) of Character :=
          ['0',
           '1',
           '2',
           '3',
           '4',
           '5',
           '6',
           '7',
           '8',
           '9',
           'A',
           'B',
           'C',
           'D',
           'E',
           'F'];
      Half_Byte_1 : constant Interfaces.Unsigned_8 := Byte mod 16;
      Half_Byte_2 : constant Interfaces.Unsigned_8 := Byte / 16;
   begin
      return Hex_Chars (Half_Byte_2) & Hex_Chars (Half_Byte_1);
   end Hex;

   subtype Payload_1 is Byte_Array (0 .. 47);
   subtype Payload_2 is Byte_Array (0 .. 23);
   subtype Payload_3 is Byte_Array (0 .. 39);

   procedure Parse_Blkptr (Address : System.Address) is
      -- Shares a common structure (well, Blk_Prop)
      -- across non-embedded versions alike.
      type Embedded_Blkptr_Physical is record
         P1        : Payload_1;
         Blk_Prop  : Unsigned_64;
         P2        : Payload_2;
         Blk_Birth : Unsigned_64;
         P3        : Payload_3;
      end record
      with Convention => C, Size => 128 * 8;

      -- Bytes that may be embedded within this blkptr_t
      subtype Embedded_Payload is Byte_Array (0 .. 111);

      function Is_Embedded (BP : Embedded_Blkptr_Physical) return Boolean is
      begin
         return (Shift_Right (BP.Blk_Prop, 39) and 1) = 1;
      end Is_Embedded;

      function BP_Get_Compression
        (BP : Embedded_Blkptr_Physical) return Unsigned_8 is
      begin
         return Unsigned_8 (Shift_Right (BP.Blk_Prop, 32) and 16#7F#);
      end BP_Get_Compression;

      function BP_Get_LSize
        (BP : Embedded_Blkptr_Physical) return Storage_Count is
      begin
         -- 0 .. 24 uncompressed size
         return Storage_Count (BP.Blk_Prop and 16#1FFFFFF#) + 1;
      end BP_Get_LSize;

      Blkptr : Embedded_Blkptr_Physical
      with Import, Address => Address;

      Embedded : constant Boolean := Is_Embedded (Blkptr);

   begin
      if not Embedded then
         return;
      end if;

      Stats_Embedded_BPs := @ + 1;

      declare
         Payload      : Embedded_Payload;
         Compressed   : constant Unsigned_8 := BP_Get_Compression (Blkptr);
         Logical_Size : constant Storage_Count := BP_Get_LSize (Blkptr);
      begin

         Payload (0 .. 47) := Blkptr.P1;
         Payload (48 .. 71) := Blkptr.P2;
         Payload (72 .. 111) := Blkptr.P3;

         if Compressed = 15 and then Logical_Size > 1 then
            declare
               LZ4_Length          : constant Storage_Count :=
                 Storage_Count
                   (Shift_Left (Unsigned_32 (Payload (0)), 24)
                    or Shift_Left (Unsigned_32 (Payload (1)), 16)
                    or Shift_Left (Unsigned_32 (Payload (2)), 8)
                    or Unsigned_32 (Payload (3)));
               Decomp_Buffer       :
                 Byte_Array (0 .. Natural (Logical_Size - 1));
               Decompressed_Length : Integer_32;

            begin
               -- Not worth considering.
               -- The theoretical maximums may be above that.
               if LZ4_Length > 2 ** 16 then
                  -- Put_Line ("ERR: Bad compression in embedded block");
                  return;
               end if;

               Decompressed_Length :=
                 LZ4.Decompress
                   (Source               =>
                      Payload'Address + Storage_Offset'(4),
                    Destination          => Decomp_Buffer'Address,
                    Compressed_Size      => LZ4_Length,
                    Destination_Capacity => Logical_Size);
               if Decompressed_Length > 0 then
                  declare
                     Candidate_Key : constant Byte_Array :=
                       Decomp_Buffer (0 .. 31);
                     Ciphertext    : constant Byte_Array :=
                       Master_Key & HMAC_Key; -- Both are wrapped.

                     Suite_LE : constant Byte_Array (1 .. 8) :=
                       [16#08#, 0, 0, 0, 0, 0, 0, 0];
                     Vers_LE  : constant Byte_Array (1 .. 8) :=
                       [16#01#, 0, 0, 0, 0, 0, 0, 0];
                     -- zio_crypt.c
                     -- aad[0] = LE_64(key->zk_guid);
                     -- aad[1] = LE_64(crypt);
                     -- aad[2] = LE_64(key->zk_version);
                     AAD      : constant Byte_Array :=
                       Crypto_GUID & Suite_LE & Vers_LE;

                     Plaintext_Payload : Byte_Array (1 .. Ciphertext'Length);
                     Is_Authentic      : Boolean;
                  begin
                     Stats_Crypto_Attempts := @ + 1;
                     Is_Authentic :=
                       OpenSSL_CCM.AES_256_GCM_Decrypt
                         (Key        => Candidate_Key,
                          IV         => IV,
                          Ciphertext => Ciphertext,
                          Tag        => Tag,
                          AAD        => AAD,
                          Plaintext  => Plaintext_Payload);

                     if Is_Authentic then
                        Put_Line ("SUCCESS");
                        Short_Exit := True;
                        for X of Candidate_Key loop
                           Put (Hex (X) & " ");
                        end loop;
                        Put_Line ("");
                     end if;
                  end;

               else
                  -- Put_Line ("ERR: Could not decompress embedded block");
                  return;
               end if;
            end;
         else
            -- Put_Line
            --   ("ERR: Unknown or absent compression ??? ("
            --    & Compressed'Image
            --    & ")");
            return;
         end if;
         null;
      end;

   end Parse_Blkptr;

   -- I'm not aware of any ability by dnodes to exceed a logical block in size;
   subtype Extra_DNode_Slots is Storage_Count range 0 .. 31;
   type DNode_Parse_Result is record
      Extra_Slots : Extra_DNode_Slots := 0;
      Valid       : Boolean := False;
   end record;

   function Parse_DNode (Address : System.Address) return DNode_Parse_Result is
      DNode_Header : DNode_Physical
      with Address => Address;
   begin
      -- Put_Line
      --   ("dn_type="
      --    & DNode_Header.Node_Type'Image
      --    & ",indblkshift="
      --    & DNode_Header.Indirect_Block_Shift'Image
      --    & ",nlevels="
      --    & DNode_Header.N_Levels'Image
      --    & ",nblockptr="
      --    & DNode_Header.N_Block_Pointer'Image
      --    & ",bonus_type="
      --    & DNode_Header.Bonus_Type'Image
      --    & ",csum="
      --    & DNode_Header.Checksum'Image
      --    & ",compress="
      --    & DNode_Header.Compress'Image
      --    & ",flags="
      --    & DNode_Header.Flags'Image
      --    & ",sectors="
      --    & DNode_Header.Data_Block_Size_Sectors'Image
      --    & ",bonus_length="
      --    & DNode_Header.Bonus_Length'Image);

      if Storage_Count (DNode_Header.Extra_Slots) not in Extra_DNode_Slots then
         return (others => <>);
      end if;

      Stats_Valid_DNodes := @ + 1;

      if DNode_Header.Node_Type = 16#13# then
         Stats_Plain_Files := @ + 1;
         Parse_Blkptr (DNode_Header.Blkptr_0'Address);
         Parse_Blkptr (DNode_Header.Blkptr_1'Address);
         Parse_Blkptr (DNode_Header.Blkptr_2'Address);
      end if;

      return
        (Extra_Slots => Extra_DNode_Slots (DNode_Header.Extra_Slots),
         Valid       => True);
   end Parse_DNode;

   procedure Parse_Logical_Block
     (Address : System.Address; Length : Storage_Count)
   is
      Offset : Storage_Offset := 0;
      Result : DNode_Parse_Result;
   begin
      -- Put_Line ("Entering Parse_Logical_Block with len=" & Length'Image);
      loop
         exit when Offset + 512 >= Length;
         Result := Parse_DNode (Address + Offset);

         if not Result.Valid then
            -- Put_Line ("Short circuit exit from logblock");
            exit;
         end if;

         if Result.Extra_Slots /= 0 then
            Put_Line
              ("Extra slots found ... Important nodes may be ignored o_o");
            null;
         end if;

         Offset := @ + 512 + Result.Extra_Slots * 512;
      end loop;
   end Parse_Logical_Block;

   procedure Scan_Logical_Block (Address : System.Address) is
      Bytes : Logical_Block_Bytes
      with Import, Address => Address;

      LZ4_Length : constant Storage_Count :=
        Storage_Count
          (Shift_Left (Unsigned_32 (Bytes (0)), 24)
           or Shift_Left (Unsigned_32 (Bytes (1)), 16)
           or Shift_Left (Unsigned_32 (Bytes (2)), 8)
           or Unsigned_32 (Bytes (3)));

      Decompressed_Length : Integer_32;
   begin
      if LZ4_Length >= 512 and then LZ4_Length <= 16384 then
         -- TODO: define formal bounds, but these are expected
         -- to come without false-negative risk.
         Decompressed_Length :=
           LZ4.Decompress
             (Source               => Bytes'Address + Storage_Offset'(4),
              Destination          => DNode_Array_Decompression_Buffer'Address,
              Compressed_Size      => LZ4_Length,
              Destination_Capacity => DNode_Array_Decompression_Buffer'Length);

         if Decompressed_Length >= 0 then
            Stats_LZ4_Decompressed := @ + 1;

            Parse_Logical_Block
              (DNode_Array_Decompression_Buffer'Address,
               Storage_Count (Decompressed_Length));
         end if;
      end if;
   end Scan_Logical_Block;

   procedure Scan_File (File_Name : String) is
      File         : Mapped_File;
      Reg          : Mapped_Region;
      Offs         : File_Size := 0;
      Total_Size   : File_Size;
      Percent_Done : File_Size;
   begin
      File := Open_Read (File_Name);
      Total_Size := Length (File);
      while Offs < Total_Size loop
         Read
           (File    => File,
            Region  => Reg,
            Offset  => Offs,
            Length  => Logical_Block_Size,
            Mutable => False,
            Advice  => Use_Sequential);

         exit when Mmap.Long.Last (Reg) /= Logical_Block_Size;
         Stats_Blocks_Scanned := @ + 1;

         if Stats_Blocks_Scanned mod (10 ** 9 / Block_Size) = 0 then
            Percent_Done := (Offs * 100) / Total_Size;
            Put_Line
              (Percent_Done'Image
               & "%, "
               & Stats_Crypto_Attempts'Image
               & " decryptions so far");
         end if;

         -- Put_Line ("Begin at offset " & Offs'Image);
         Scan_Logical_Block (Address => Data_Address (Reg));

         if Short_Exit then
            exit;
         end if;

         Offs := @ + Block_Size;
      end loop;

      Put_Line ("Finished.");
      Put_Line ("Blocks              : " & Stats_Blocks_Scanned'Image);
      Put_Line ("Valid LZ4           : " & Stats_LZ4_Decompressed'Image);
      Put_Line ("Valid dnode_phys_t  : " & Stats_Valid_DNodes'Image);
      Put_Line ("Plains              : " & Stats_Plain_Files'Image);
      Put_Line ("Embedded blkptr_t   : " & Stats_Embedded_BPs'Image);
      Put_Line ("Decryptions         : " & Stats_Crypto_Attempts'Image);
   end Scan_File;
end Scanner;
