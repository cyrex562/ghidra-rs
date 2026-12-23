
undefined1 __cdecl __fixdfti(ulong128 *param_1,double param_2)

{
  uint uVar1;
  uint uVar2;
  char cVar3;
  byte bVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  int iVar8;
  uint uVar9;
  bool bVar10;
  bool bVar11;
  uint in_stack_00000008;
  uint local_30 [8];
  
  uVar5 = param_2._0_4_ >> 0x14 & 0x7ff;
  local_30[1] = (param_2._0_4_ & 0xfffff) + 0xfffff + (uint)(in_stack_00000008 != 0) +
                (uint)(0xfffffffe < in_stack_00000008 - 1);
  if (uVar5 < 0x3ff) {
    uVar6 = 0;
    uVar7 = 0;
    uVar9 = 0;
    uVar5 = 0;
  }
  else if (uVar5 - 0x47e < 0xffffff81) {
    uVar6 = -(uint)(-1 < (int)param_2._0_4_);
    uVar5 = (uint)(-1 < (int)param_2._0_4_ != 0);
    uVar7 = -uVar5;
    uVar5 = (uint)(uVar5 != 0);
    uVar9 = -uVar5;
    uVar5 = 0x80000000 - (uVar5 != 0);
  }
  else {
    cVar3 = (char)(param_2._0_4_ >> 0x14);
    if (uVar5 < 0x433) {
      uVar9 = 0;
      bVar4 = 0x33 - cVar3;
      uVar5 = local_30[1] >> (bVar4 & 0x1f);
      uVar7 = uVar5;
      uVar6 = in_stack_00000008 >> (bVar4 & 0x1f) | local_30[1] << 0x20 - (bVar4 & 0x1f);
      if ((bVar4 & 0x20) != 0) {
        uVar7 = 0;
        uVar6 = uVar5;
      }
      uVar5 = 0;
    }
    else {
      bVar4 = cVar3 + 0x4d;
      local_30[3] = 0;
      local_30[2] = 0;
      iVar8 = (int)(char)-(bVar4 >> 3 & 0xc);
      uVar7 = *(uint *)((int)local_30 + iVar8 + 8);
      uVar6 = *(uint *)((int)local_30 + iVar8 + 4);
      uVar5 = *(int *)((int)local_30 + iVar8 + 0xc) << (bVar4 & 0x1f) |
              uVar7 >> 0x20 - (bVar4 & 0x1f);
      uVar9 = uVar7 << (bVar4 & 0x1f) | uVar6 >> 0x20 - (bVar4 & 0x1f);
      uVar7 = uVar6 << (bVar4 & 0x1f) | *(uint *)((int)local_30 + iVar8) >> 0x20 - (bVar4 & 0x1f);
      uVar6 = *(uint *)((int)local_30 + iVar8) << (bVar4 & 0x1f);
    }
    if ((int)param_2._0_4_ < 0) {
      bVar10 = uVar6 != 0;
      uVar6 = -uVar6;
      bVar11 = uVar7 != 0;
      uVar1 = -uVar7;
      uVar7 = uVar1 - bVar10;
      uVar1 = (uint)(bVar11 || uVar1 < bVar10);
      bVar10 = uVar9 != 0;
      uVar2 = -uVar9;
      uVar9 = uVar2 - uVar1;
      uVar5 = -(uint)(bVar10 || uVar2 < uVar1) - uVar5;
    }
  }
  *(uint *)param_1 = uVar6;
  *(uint *)((int)param_1 + 4) = uVar7;
  *(uint *)((int)param_1 + 8) = uVar9;
  *(uint *)((int)param_1 + 0xc) = uVar5;
  return (char)param_1;
}

