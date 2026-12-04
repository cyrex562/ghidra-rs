
longlong FUN_140036b10(longlong *param_1)

{
  code *pcVar1;
  undefined1 auVar2 [16];
  
  auVar2[0] = -((char)*param_1 == '\0');
  auVar2[1] = -(*(char *)((longlong)param_1 + 1) == '\0');
  auVar2[2] = -(*(char *)((longlong)param_1 + 2) == '\0');
  auVar2[3] = -(*(char *)((longlong)param_1 + 3) == '\0');
  auVar2[4] = -(*(char *)((longlong)param_1 + 4) == '\0');
  auVar2[5] = -(*(char *)((longlong)param_1 + 5) == '\0');
  auVar2[6] = -(*(char *)((longlong)param_1 + 6) == '\0');
  auVar2[7] = -(*(char *)((longlong)param_1 + 7) == '\0');
  auVar2[8] = -((char)param_1[1] == '\0');
  auVar2[9] = -(*(char *)((longlong)param_1 + 9) == '\0');
  auVar2[10] = -(*(char *)((longlong)param_1 + 10) == '\0');
  auVar2[0xb] = -(*(char *)((longlong)param_1 + 0xb) == '\0');
  auVar2[0xc] = -(*(char *)((longlong)param_1 + 0xc) == '\0');
  auVar2[0xd] = -(*(char *)((longlong)param_1 + 0xd) == '\0');
  auVar2[0xe] = -(*(char *)((longlong)param_1 + 0xe) == '\0');
  auVar2[0xf] = -(*(char *)((longlong)param_1 + 0xf) == -0x80);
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
  return -*param_1;
}

