
int __cdecl __fixxfsi(float10 param_1)

{
  int iVar1;
  uint uVar2;
  byte bVar3;
  uint uVar4;
  uint uVar5;
  uint local_40 [14];
  
  uVar4 = (uint)param_1._8_2_;
  iVar1 = 0;
  if (0x3ffe < (uVar4 & 0x7fff)) {
    if (0xffffffe0 < (uVar4 & 0x7fff) - 0x401e) {
      local_40[3] = 0;
      local_40[2] = 0;
      local_40[4] = 0;
      local_40[5] = 0;
      local_40[6] = 0;
      local_40[7] = 0;
      local_40[0] = param_1._0_4_;
      local_40[1] = param_1._4_4_;
      bVar3 = 0x3e - (char)((unkuint10)param_1 >> 0x40);
      uVar2 = (uint)(bVar3 >> 3 & 0xc);
      bVar3 = bVar3 & 0x1f;
      uVar5 = *(uint *)((int)local_40 + uVar2) >> bVar3 |
              *(int *)((int)local_40 + uVar2 + 4) << 0x20 - bVar3;
      uVar2 = -uVar5;
      if ((uVar4 & 0x80000000) == 0) {
        uVar2 = uVar5;
      }
      return uVar2;
    }
    iVar1 = -0x80000000 - (uint)((uVar4 & 0x80000000) == 0);
  }
  return iVar1;
}

