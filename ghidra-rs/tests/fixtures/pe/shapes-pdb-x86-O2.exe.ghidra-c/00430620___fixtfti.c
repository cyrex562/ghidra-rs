
undefined1 __cdecl __fixtfti(ulong128 *param_1,float16 param_2)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  char cVar4;
  byte bVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  bool bVar10;
  bool bVar11;
  uint in_stack_00000020;
  uint local_60 [20];
  
  uVar7 = in_stack_00000020 >> 0x10 & 0x7fff;
  if (uVar7 < 0x3fff) {
    uVar9 = 0;
    uVar6 = 0;
    uVar8 = 0;
    uVar7 = 0;
  }
  else if (uVar7 - 0x407e < 0xffffff81) {
    uVar9 = -((int)in_stack_00000020 >> 0x1f) - 1;
    uVar7 = (uint)(-((int)in_stack_00000020 >> 0x1f) != 0);
    uVar6 = uVar7 - 1;
    uVar7 = (uint)(uVar7 != 0);
    uVar8 = uVar7 - 1;
    uVar7 = (uVar7 != 0) + 0x7fffffff;
  }
  else {
    local_60[0xf] = in_stack_00000020 & 0xffff | 0x10000;
    cVar4 = (char)(in_stack_00000020 >> 0x10);
    if (uVar7 < 0x406f) {
      local_60[0] = param_2._8_4_;
      local_60[1] = param_2._12_4_;
      local_60[3] = local_60[0xf];
      bVar5 = 0x6f - cVar4;
      local_60[4] = 0;
      local_60[5] = 0;
      local_60[6] = 0;
      local_60[7] = 0;
      uVar2 = (uint)(bVar5 >> 3 & 0xc);
      uVar9 = *(uint *)((int)local_60 + uVar2 + 8);
      uVar7 = *(uint *)((int)local_60 + uVar2 + 0xc);
      uVar8 = uVar9 >> (bVar5 & 0x1f) | uVar7 << 0x20 - (bVar5 & 0x1f);
      uVar7 = uVar7 >> (bVar5 & 0x1f);
      uVar1 = *(uint *)((int)local_60 + uVar2 + 4);
      uVar6 = uVar1 >> (bVar5 & 0x1f) | uVar9 << 0x20 - (bVar5 & 0x1f);
      uVar9 = *(uint *)((int)local_60 + uVar2) >> (bVar5 & 0x1f) | uVar1 << 0x20 - (bVar5 & 0x1f);
    }
    else {
      bVar5 = cVar4 + 0x11;
      local_60[0xc] = param_2._8_4_;
      local_60[0xd] = param_2._12_4_;
      local_60[8] = 0;
      local_60[9] = 0;
      local_60[10] = 0;
      local_60[0xb] = 0;
      iVar3 = (int)(char)-(bVar5 >> 3 & 0xc);
      uVar8 = *(uint *)((int)local_60 + iVar3 + 0x38);
      uVar9 = *(uint *)((int)local_60 + iVar3 + 0x30);
      uVar6 = *(uint *)((int)local_60 + iVar3 + 0x34);
      uVar7 = *(int *)((int)local_60 + iVar3 + 0x3c) << (bVar5 & 0x1f) |
              uVar8 >> 0x20 - (bVar5 & 0x1f);
      uVar8 = uVar8 << (bVar5 & 0x1f) | uVar6 >> 0x20 - (bVar5 & 0x1f);
      uVar6 = uVar6 << (bVar5 & 0x1f) | uVar9 >> 0x20 - (bVar5 & 0x1f);
      uVar9 = uVar9 << (bVar5 & 0x1f);
    }
    if ((int)in_stack_00000020 < 0) {
      bVar10 = uVar9 != 0;
      uVar9 = -uVar9;
      bVar11 = uVar6 != 0;
      uVar1 = -uVar6;
      uVar6 = uVar1 - bVar10;
      uVar1 = (uint)(bVar11 || uVar1 < bVar10);
      bVar10 = uVar8 != 0;
      uVar2 = -uVar8;
      uVar8 = uVar2 - uVar1;
      uVar7 = -(uint)(bVar10 || uVar2 < uVar1) - uVar7;
    }
  }
  *(uint *)param_1 = uVar9;
  *(uint *)((int)param_1 + 4) = uVar6;
  *(uint *)((int)param_1 + 8) = uVar8;
  *(uint *)((int)param_1 + 0xc) = uVar7;
  return (char)param_1;
}

