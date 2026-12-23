
undefined1 __cdecl __fixunsxfti(ulong128 *param_1,float10 param_2)

{
  char cVar1;
  byte bVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  int iVar8;
  uint local_60 [20];
  
  uVar3 = (int)param_2._4_2_ & 0x7fff;
  if (uVar3 < 0x3fff || ((int)param_2._4_2_ & 0x80000000U) != 0) {
    uVar6 = 0;
    uVar7 = 0;
    uVar3 = 0;
    uVar4 = 0;
  }
  else if (uVar3 - 0x407f < 0xffffff80) {
    uVar6 = 0xffffffff;
    uVar7 = 0xffffffff;
    uVar3 = 0xffffffff;
    uVar4 = 0xffffffff;
  }
  else {
    cVar1 = (char)((unkuint10)param_2 >> 0x20);
    if (uVar3 < 0x403e) {
      local_60[1] = param_2._0_4_;
      local_60[3] = 0;
      local_60[2] = 0;
      bVar2 = 0x3e - cVar1;
      local_60[4] = 0;
      local_60[5] = 0;
      local_60[6] = 0;
      local_60[7] = 0;
      uVar5 = (uint)(bVar2 >> 3 & 0xc);
      uVar3 = *(uint *)((int)local_60 + uVar5 + 8);
      uVar6 = *(uint *)((int)local_60 + uVar5 + 4);
      uVar7 = uVar6 >> (bVar2 & 0x1f) | uVar3 << 0x20 - (bVar2 & 0x1f);
      uVar6 = *(uint *)((int)local_60 + uVar5) >> (bVar2 & 0x1f) | uVar6 << 0x20 - (bVar2 & 0x1f);
      uVar4 = 0;
      uVar3 = (uVar3 >> (bVar2 & 0x1f) |
              *(int *)((int)local_60 + uVar5 + 0xc) << 0x20 - (bVar2 & 0x1f)) & 0xffff;
    }
    else {
      bVar2 = cVar1 + 0x42;
      local_60[0xd] = param_2._0_4_;
      local_60[0xf] = 0;
      local_60[0xe] = 0;
      local_60[8] = 0;
      local_60[9] = 0;
      local_60[10] = 0;
      local_60[0xb] = 0;
      iVar8 = (int)(char)-(bVar2 >> 3 & 0xc);
      uVar3 = *(uint *)((int)local_60 + iVar8 + 0x38);
      uVar6 = *(uint *)((int)local_60 + iVar8 + 0x30);
      uVar7 = *(uint *)((int)local_60 + iVar8 + 0x34);
      uVar4 = *(int *)((int)local_60 + iVar8 + 0x3c) << (bVar2 & 0x1f) |
              uVar3 >> 0x20 - (bVar2 & 0x1f);
      uVar3 = uVar3 << (bVar2 & 0x1f) | uVar7 >> 0x20 - (bVar2 & 0x1f);
      uVar7 = uVar7 << (bVar2 & 0x1f) | uVar6 >> 0x20 - (bVar2 & 0x1f);
      uVar6 = uVar6 << (bVar2 & 0x1f);
    }
  }
  *(uint *)param_1 = uVar6;
  *(uint *)((int)param_1 + 4) = uVar7;
  *(uint *)((int)param_1 + 8) = uVar3;
  *(uint *)((int)param_1 + 0xc) = uVar4;
  return (char)param_1;
}

