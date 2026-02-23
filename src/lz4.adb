
package body LZ4 is
   function Decompress
     (Source               : System.Address;
      Destination          : System.Address;
      Compressed_Size      : Storage_Count;
      Destination_Capacity : Storage_Count) return Integer_32
      is
      begin
      return Integer_32 (C_LZ4_decompress_safe (src => Source,
                                                dst => Destination,
                                                compressedSize => int (Compressed_Size),
                                                dstCapacity => int (Destination_Capacity)));
                                                end Decompress;
end LZ4;