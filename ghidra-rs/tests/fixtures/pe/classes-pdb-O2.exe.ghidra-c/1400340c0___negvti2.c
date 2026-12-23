
ulong128 * __cdecl __negvti2(ulong128 *__return_storage_ptr__,ulong128 *param_1)

{
  code *pcVar1;
  undefined1 auVar2 [16];
  
  auVar2[0] = -((char)*__return_storage_ptr__ == '\0');
  auVar2[1] = -(*(char *)((longlong)__return_storage_ptr__ + 1) == '\0');
  auVar2[2] = -(*(char *)((longlong)__return_storage_ptr__ + 2) == '\0');
  auVar2[3] = -(*(char *)((longlong)__return_storage_ptr__ + 3) == '\0');
  auVar2[4] = -(*(char *)((longlong)__return_storage_ptr__ + 4) == '\0');
  auVar2[5] = -(*(char *)((longlong)__return_storage_ptr__ + 5) == '\0');
  auVar2[6] = -(*(char *)((longlong)__return_storage_ptr__ + 6) == '\0');
  auVar2[7] = -(*(char *)((longlong)__return_storage_ptr__ + 7) == '\0');
  auVar2[8] = -(*(char *)((longlong)__return_storage_ptr__ + 8) == '\0');
  auVar2[9] = -(*(char *)((longlong)__return_storage_ptr__ + 9) == '\0');
  auVar2[10] = -(*(char *)((longlong)__return_storage_ptr__ + 10) == '\0');
  auVar2[0xb] = -(*(char *)((longlong)__return_storage_ptr__ + 0xb) == '\0');
  auVar2[0xc] = -(*(char *)((longlong)__return_storage_ptr__ + 0xc) == '\0');
  auVar2[0xd] = -(*(char *)((longlong)__return_storage_ptr__ + 0xd) == '\0');
  auVar2[0xe] = -(*(char *)((longlong)__return_storage_ptr__ + 0xe) == '\0');
  auVar2[0xf] = -(*(char *)((longlong)__return_storage_ptr__ + 0xf) == -0x80);
  if ((ushort)((ushort)(SUB161(auVar2 >> 7,0) & 1) | (ushort)(SUB161(auVar2 >> 0xf,0) & 1) << 1 |
               (ushort)(SUB161(auVar2 >> 0x17,0) & 1) << 2 |
               (ushort)(SUB161(auVar2 >> 0x1f,0) & 1) << 3 |
               (ushort)(SUB161(auVar2 >> 0x27,0) & 1) << 4 |
               (ushort)(SUB161(auVar2 >> 0x2f,0) & 1) << 5 |
               (ushort)(SUB161(auVar2 >> 0x37,0) & 1) << 6 |
               (ushort)(SUB161(auVar2 >> 0x3f,0) & 1) << 7 |
               (ushort)(SUB161(auVar2 >> 0x47,0) & 1) << 8 |
               (ushort)(SUB161(auVar2 >> 0x4f,0) & 1) << 9 |
               (ushort)(SUB161(auVar2 >> 0x57,0) & 1) << 10 |
               (ushort)(SUB161(auVar2 >> 0x5f,0) & 1) << 0xb |
               (ushort)(SUB161(auVar2 >> 0x67,0) & 1) << 0xc |
               (ushort)(SUB161(auVar2 >> 0x6f,0) & 1) << 0xd |
               (ushort)(SUB161(auVar2 >> 0x77,0) & 1) << 0xe | (ushort)(auVar2[0xf] >> 7) << 0xf) ==
      0xffff) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return (ulong128 *)-(longlong)*__return_storage_ptr__;
}

