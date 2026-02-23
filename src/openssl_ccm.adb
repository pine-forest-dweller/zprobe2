pragma Ada_2022;

with System;
with Interfaces;   use Interfaces;
with Interfaces.C; use Interfaces.C;

package body OpenSSL_CCM is
   type EVP_CIPHER_CTX_Ptr is new System.Address;
   type EVP_CIPHER_Ptr is new System.Address;
   type Engine_Ptr is new System.Address;

   EVP_CTRL_AEAD_SET_IVLEN : constant int := 9;
   EVP_CTRL_AEAD_SET_TAG   : constant int := 17;

   function EVP_aes_256_gcm return EVP_CIPHER_Ptr;
   pragma Import (C, EVP_aes_256_gcm, "EVP_aes_256_gcm");

   function EVP_CIPHER_CTX_new return EVP_CIPHER_CTX_Ptr;
   pragma Import (C, EVP_CIPHER_CTX_new, "EVP_CIPHER_CTX_new");

   procedure EVP_CIPHER_CTX_free (Ctx : EVP_CIPHER_CTX_Ptr);
   pragma Import (C, EVP_CIPHER_CTX_free, "EVP_CIPHER_CTX_free");

   function EVP_DecryptInit_ex
     (Ctx    : EVP_CIPHER_CTX_Ptr;
      Cipher : EVP_CIPHER_Ptr;
      Impl   : Engine_Ptr;
      Key    : System.Address;
      IV     : System.Address) return int;
   pragma Import (C, EVP_DecryptInit_ex, "EVP_DecryptInit_ex");

   function EVP_CIPHER_CTX_ctrl
     (Ctx      : EVP_CIPHER_CTX_Ptr;
      Type_Cmd : int;
      Arg      : int;
      Ptr      : System.Address) return int;
   pragma Import (C, EVP_CIPHER_CTX_ctrl, "EVP_CIPHER_CTX_ctrl");

   function EVP_DecryptUpdate
     (Ctx     : EVP_CIPHER_CTX_Ptr;
      Out_Buf : System.Address;
      Out_Len : access int;
      In_Buf  : System.Address;
      In_Len  : int) return int;
   pragma Import (C, EVP_DecryptUpdate, "EVP_DecryptUpdate");

   function EVP_DecryptFinal_ex
     (Ctx : EVP_CIPHER_CTX_Ptr; Out_Buf : System.Address; Out_Len : access int)
      return int;
   pragma Import (C, EVP_DecryptFinal_ex, "EVP_DecryptFinal_ex");

   -- Thick layering.
   function AES_256_GCM_Decrypt
     (Key        : Byte_Array;
      IV         : Byte_Array;
      Ciphertext : Byte_Array;
      Tag        : Byte_Array;
      AAD        : Byte_Array;
      Plaintext  : out Byte_Array) return Boolean
   is
      Ctx : EVP_CIPHER_CTX_Ptr;
      Len : aliased int := 0;
      Res : int;
   begin
      Ctx := EVP_CIPHER_CTX_new;
      if Ctx = EVP_CIPHER_CTX_Ptr (System.Null_Address) then
         return False;
      end if;

      Res :=
        EVP_DecryptInit_ex
          (Ctx,
           EVP_aes_256_gcm,
           Engine_Ptr (System.Null_Address),
           System.Null_Address,
           System.Null_Address);
      if Res <= 0 then
         EVP_CIPHER_CTX_free (Ctx);
         return False;
      end if;

      Res :=
        EVP_CIPHER_CTX_ctrl
          (Ctx, EVP_CTRL_AEAD_SET_IVLEN, IV'Length, System.Null_Address);
      if Res <= 0 then
         EVP_CIPHER_CTX_free (Ctx);
         return False;
      end if;

      Res :=
        EVP_DecryptInit_ex
          (Ctx,
           EVP_CIPHER_Ptr (System.Null_Address),
           Engine_Ptr (System.Null_Address),
           Key (Key'First)'Address,
           IV (IV'First)'Address);
      if Res <= 0 then
         EVP_CIPHER_CTX_free (Ctx);
         return False;
      end if;

      if AAD'Length > 0 then
         Res :=
           EVP_DecryptUpdate
             (Ctx,
              System.Null_Address,
              Len'Access,
              AAD (AAD'First)'Address,
              AAD'Length);
         if Res <= 0 then
            EVP_CIPHER_CTX_free (Ctx);
            return False;
         end if;
      end if;

      Res :=
        EVP_DecryptUpdate
          (Ctx,
           Plaintext (Plaintext'First)'Address,
           Len'Access,
           Ciphertext (Ciphertext'First)'Address,
           Ciphertext'Length);
      if Res <= 0 then
         EVP_CIPHER_CTX_free (Ctx);
         return False;
      end if;

      Res :=
        EVP_CIPHER_CTX_ctrl
          (Ctx, EVP_CTRL_AEAD_SET_TAG, Tag'Length, Tag (Tag'First)'Address);
      if Res <= 0 then
         EVP_CIPHER_CTX_free (Ctx);
         return False;
      end if;

      Res := EVP_DecryptFinal_ex (Ctx, System.Null_Address, Len'Access);

      EVP_CIPHER_CTX_free (Ctx);
      return Res > 0;
   end AES_256_GCM_Decrypt;

end OpenSSL_CCM;
