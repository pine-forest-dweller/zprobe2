pragma Ada_2022;

with GNAT.Command_Line;     use GNAT.Command_Line;
with Ada.Text_IO;           use Ada.Text_IO;
with Ada.Strings.Unbounded; use Ada.Strings.Unbounded;
with Interfaces;            use Interfaces;
with Ada.Strings.Fixed;
with Ada.Strings.Maps;

use Ada.Strings;
use Ada.Strings.Fixed;

with OpenSSL_CCM;
with Scanner; use Scanner;

procedure Zprobe2 is
   Source_File : Unbounded_String;
   Has_Source  : Boolean := False;
   Master_Key  : Byte_Array (0 .. 31);
   Has_Master  : Boolean := False;
   HMAC_Key    : Byte_Array (0 .. 63);
   Has_HMAC    : Boolean := False;
   IV          : Byte_Array (0 .. 11);
   Has_IV      : Boolean := False;
   Tag         : Byte_Array (0 .. 15); -- 31?
   Has_Tag     : Boolean := False;
   Crypto_GUID : Byte_Array (0 .. 7);
   Has_GUID    : Boolean := False;

   function Parse_ZFS_Hex (Input : String) return Byte_Array is
      Delimiters : constant Maps.Character_Set :=
        Maps.To_Set (" ," & ASCII.HT & ASCII.CR & ASCII.LF);

      Start_Idx : Positive := Input'First;
      End_Idx   : Natural := 0;
      Result    : Byte_Array (1 .. Input'Length);
      Count     : Natural := 0;
   begin
      while Start_Idx <= Input'Last loop
         Find_Token
           (Source => Input (Start_Idx .. Input'Last),
            Set    => Delimiters,
            Test   => Outside,
            First  => Start_Idx,
            Last   => End_Idx);

         exit when End_Idx = 0;

         declare
            Token   : constant String := Input (Start_Idx .. End_Idx);
            Hex_Str : String (1 .. Token'Length);
            Hex_Len : Natural := 0;
         begin
            if Token'Length >= 2
              and then (Token (Token'First .. Token'First + 1) = "0x")
            then
               Hex_Len := Token'Length - 2;
               Hex_Str (1 .. Hex_Len) := Token (Token'First + 2 .. Token'Last);
            else
               Hex_Len := Token'Length;
               Hex_Str (1 .. Hex_Len) := Token;
            end if;

            Count := Count + 1;

            -- Slow, but not intended for AOB matching, only bringup.
            Result (Count) :=
              Unsigned_8'Value ("16#" & Hex_Str (1 .. Hex_Len) & "#");
         end;

         Start_Idx := End_Idx + 1;
      end loop;

      return Result (1 .. Count);
   end Parse_ZFS_Hex;

   function Parse_LE64_String (Input : String) return Byte_Array is
      Start_Idx : Positive := Input'First + 2;
      Val       : Interfaces.Unsigned_64;
      Result    : Byte_Array (0 .. 7);
   begin
      declare
         Format : constant String :=
           "16#" & Input (Start_Idx .. Input'Last) & "#";
      begin
         Val := Interfaces.Unsigned_64'Value (Format);
      end;

      for I in 0 .. 7 loop
         Result (I) := Interfaces.Unsigned_8 (Val and 16#FF#);
         Val := Interfaces.Shift_Right (Val, 8);
      end loop;

      return Result;
   end Parse_LE64_String;

   function Parse_ZFS_Hex (Input : Unbounded_String) return Byte_Array is
   begin
      return Parse_ZFS_Hex (To_String (Input));
   end Parse_ZFS_Hex;

   procedure Print_Usage is
   begin
      Put_Line
        ("Usage: zprobe2 --source=PATH --master_key=STRING --hmac_key=STRING --iv=STRING --tag=STRING");
   end Print_Usage;
begin
   loop
      case Getopt
             (Switches =>
                "-source= -master_key= -hmac_key= -iv= -tag= -crypto_guid=")
      is
         when '-'    =>
            if Full_Switch = "-source" then
               Source_File := To_Unbounded_String (Parameter);
               Has_Source := True;
            elsif Full_Switch = "-master_key" then
               Master_Key := Parse_ZFS_Hex (Parameter);
               Has_Master := True;
            elsif Full_Switch = "-hmac_key" then
               HMAC_Key := Parse_ZFS_Hex (Parameter);
               Has_HMAC := True;
            elsif Full_Switch = "-iv" then
               IV := Parse_ZFS_Hex (Parameter);
               Has_IV := True;
            elsif Full_Switch = "-tag" then
               Tag := Parse_ZFS_Hex (Parameter);
               Has_Tag := True;
            elsif Full_Switch = "-crypto_guid" then
               Crypto_GUID := Parse_LE64_String (Parameter);
               Has_GUID := True;
            end if;

         when others =>
            exit;
      end case;
   end loop;

   if not (Has_Master and Has_HMAC and Has_IV and Has_Tag and Has_GUID) then
      Print_Usage;
      return;
   end if;

   Scanner.Master_Key := Master_Key;
   Scanner.HMAC_Key := HMAC_Key;
   Scanner.IV := IV;
   Scanner.Tag := Tag;
   Scanner.Crypto_GUID := Crypto_GUID;

   if Has_Source then
      Scanner.Scan_File (To_String (Source_File));
   else
      Print_Usage;
      return;
   end if;
end Zprobe2;
