with Interfaces; use Interfaces;

package Scanner is
   Block_Size         : constant := 4096; -- ashift=12, standard.
   Logical_Block_Size : constant := 16384; -- ZFS-specific.

   type Byte_Array is array (Natural range <>) of Unsigned_8;

   -- Hacky.
   Master_Key  : Byte_Array (0 .. 31);
   HMAC_Key    : Byte_Array (0 .. 63);
   IV          : Byte_Array (0 .. 11);
   Tag         : Byte_Array (0 .. 15);
   Crypto_GUID : Byte_Array (0 .. 7);

   procedure Scan_File (File_Name : String);
end Scanner;
