with System;
with Interfaces;              use Interfaces;
with Interfaces.C;            use Interfaces.C;
with System.Storage_Elements; use System.Storage_Elements;

package LZ4 is
   function Decompress
     (Source               : System.Address;
      Destination          : System.Address;
      Compressed_Size      : Storage_Count;
      Destination_Capacity : Storage_Count) return Integer_32;
private

   function C_LZ4_decompress_safe
     (src            : System.Address;
      dst            : System.Address;
      compressedSize : int;
      dstCapacity    : int) return int
   with
     Import        => True,
     Convention    => C,
     External_Name => "LZ4_decompress_safe";
end LZ4;
