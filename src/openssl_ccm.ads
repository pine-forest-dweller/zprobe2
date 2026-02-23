with Scanner;

package OpenSSL_CCM is
   use Scanner;
   function AES_256_GCM_Decrypt
     (Key        : Byte_Array;
      IV         : Byte_Array;
      Ciphertext : Byte_Array;
      Tag        : Byte_Array;
      AAD        : Byte_Array;
      Plaintext  : out Byte_Array) return Boolean
   with Pre => Plaintext'Length >= Ciphertext'Length;
end OpenSSL_CCM;
