
undefined1 __cdecl __fixunsdfti(ulong128 *param_1,double param_2)

{
  char cVar1;
  byte bVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  int iVar7;
  uint in_stack_00000008;
  uint local_30 [8];
  
  uVar3 = param_2._0_4_ >> 0x14 & 0x7ff;
  local_30[1] = (param_2._0_4_ & 0xfffff) + 0xfffff + (uint)(in_stack_00000008 != 0) +
                (uint)(0xfffffffe < in_stack_00000008 - 1);
  if (uVar3 < 0x3ff || (int)param_2._0_4_ < 0) {
    uVar3 = 0;
    uVar6 = 0;
    uVar5 = 0;
    uVar4 = 0;
  }
  else if (uVar3 - 0x47f < 0xffffff80) {
    uVar3 = 0xffffffff;
    uVar6 = 0xffffffff;
    uVar5 = 0xffffffff;
    uVar4 = 0xffffffff;
  }
  else {
    cVar1 = (char)(param_2._0_4_ >> 0x14);
    if (uVar3 < 0x433) {
      uVar5 = 0;
      bVar2 = 0x33 - cVar1;
      uVar4 = local_30[1] >> (bVar2 & 0x1f);
      uVar6 = uVar4;
      uVar3 = in_stack_00000008 >> (bVar2 & 0x1f) | local_30[1] << 0x20 - (bVar2 & 0x1f);
      if ((bVar2 & 0x20) != 0) {
        uVar6 = 0;
        uVar3 = uVar4;
      }
      uVar4 = 0;
    }
    else {
      bVar2 = cVar1 + 0x4d;
      local_30[3] = 0;
      local_30[2] = 0;
      iVar7 = (int)(char)-(bVar2 >> 3 & 0xc);
      uVar3 = *(uint *)((int)local_30 + iVar7 + 8);
      uVar6 = *(uint *)((int)local_30 + iVar7 + 4);
      uVar4 = *(int *)((int)local_30 + iVar7 + 0xc) << (bVar2 & 0x1f) |
              uVar3 >> 0x20 - (bVar2 & 0x1f);
      uVar5 = uVar3 << (bVar2 & 0x1f) | uVar6 >> 0x20 - (bVar2 & 0x1f);
      uVar6 = uVar6 << (bVar2 & 0x1f) | *(uint *)((int)local_30 + iVar7) >> 0x20 - (bVar2 & 0x1f);
      uVar3 = *(uint *)((int)local_30 + iVar7) << (bVar2 & 0x1f);
    }
  }
  *(uint *)param_1 = uVar3;
  *(uint *)((int)param_1 + 4) = uVar6;
  *(uint *)((int)param_1 + 8) = uVar5;
  *(uint *)((int)param_1 + 0xc) = uVar4;
  return (char)param_1;
}

