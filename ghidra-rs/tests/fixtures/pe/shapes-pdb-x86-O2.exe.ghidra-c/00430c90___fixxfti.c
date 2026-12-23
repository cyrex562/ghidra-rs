
undefined1 __cdecl __fixxfti(ulong128 *param_1,float10 param_2)

{
  uint uVar1;
  char cVar2;
  byte bVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  int iVar9;
  bool bVar10;
  bool bVar11;
  uint local_60 [20];
  
  uVar7 = (uint)param_2._4_2_;
  uVar4 = uVar7 & 0x7fff;
  if (uVar4 < 0x3fff) {
    uVar6 = 0;
    uVar8 = 0;
    uVar5 = 0;
    uVar4 = 0;
  }
  else if (uVar4 - 0x407e < 0xffffff81) {
    uVar4 = (uint)((uVar7 & 0x80000000) == 0);
    uVar6 = -uVar4;
    uVar4 = (uint)(uVar4 != 0);
    uVar8 = -uVar4;
    uVar4 = (uint)(uVar4 != 0);
    uVar5 = -uVar4;
    uVar4 = 0x80000000 - (uVar4 != 0);
  }
  else {
    cVar2 = (char)((unkuint10)param_2 >> 0x20);
    if (uVar4 < 0x403e) {
      local_60[1] = param_2._0_4_;
      local_60[3] = 0;
      local_60[2] = 0;
      bVar3 = 0x3e - cVar2;
      local_60[4] = 0;
      local_60[5] = 0;
      local_60[6] = 0;
      local_60[7] = 0;
      uVar5 = (uint)(bVar3 >> 3 & 0xc);
      uVar4 = *(uint *)((int)local_60 + uVar5 + 4);
      uVar1 = *(uint *)((int)local_60 + uVar5 + 8);
      uVar8 = uVar4 >> (bVar3 & 0x1f) | uVar1 << 0x20 - (bVar3 & 0x1f);
      uVar6 = *(uint *)((int)local_60 + uVar5) >> (bVar3 & 0x1f) | uVar4 << 0x20 - (bVar3 & 0x1f);
      uVar4 = 0;
      uVar5 = (uVar1 >> (bVar3 & 0x1f) |
              *(int *)((int)local_60 + uVar5 + 0xc) << 0x20 - (bVar3 & 0x1f)) & 0xffff;
    }
    else {
      bVar3 = cVar2 + 0x42;
      local_60[0xd] = param_2._0_4_;
      local_60[0xf] = 0;
      local_60[0xe] = 0;
      local_60[8] = 0;
      local_60[9] = 0;
      local_60[10] = 0;
      local_60[0xb] = 0;
      iVar9 = (int)(char)-(bVar3 >> 3 & 0xc);
      uVar8 = *(uint *)((int)local_60 + iVar9 + 0x38);
      uVar6 = *(uint *)((int)local_60 + iVar9 + 0x30);
      uVar1 = *(uint *)((int)local_60 + iVar9 + 0x34);
      uVar4 = *(int *)((int)local_60 + iVar9 + 0x3c) << (bVar3 & 0x1f) |
              uVar8 >> 0x20 - (bVar3 & 0x1f);
      uVar5 = uVar8 << (bVar3 & 0x1f) | uVar1 >> 0x20 - (bVar3 & 0x1f);
      uVar8 = uVar1 << (bVar3 & 0x1f) | uVar6 >> 0x20 - (bVar3 & 0x1f);
      uVar6 = uVar6 << (bVar3 & 0x1f);
    }
    if ((uVar7 & 0x80000000) != 0) {
      bVar10 = uVar6 != 0;
      uVar6 = -uVar6;
      bVar11 = uVar8 != 0;
      uVar7 = -uVar8;
      uVar8 = uVar7 - bVar10;
      uVar7 = (uint)(bVar11 || uVar7 < bVar10);
      bVar10 = uVar5 != 0;
      uVar1 = -uVar5;
      uVar5 = uVar1 - uVar7;
      uVar4 = -(uint)(bVar10 || uVar1 < uVar7) - uVar4;
    }
  }
  *(uint *)param_1 = uVar6;
  *(uint *)((int)param_1 + 4) = uVar8;
  *(uint *)((int)param_1 + 8) = uVar5;
  *(uint *)((int)param_1 + 0xc) = uVar4;
  return (char)param_1;
}

