
void FUN_00428e80(uint param_1,uint *param_2)

{
  bool bVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  bool bVar8;
  uint local_28 [4];
  
  uVar4 = (param_1 & 0x7fff) >> 10;
  if (uVar4 < 0xf) {
    uVar3 = 0;
    uVar4 = 0;
    uVar5 = 0;
    uVar6 = 0;
  }
  else if (uVar4 == 0x1f) {
    uVar4 = (int)(short)param_1 >> 0xf;
    uVar3 = ~uVar4;
    uVar4 = uVar4 ^ 0x7fffffff;
    uVar5 = uVar3;
    uVar6 = uVar3;
  }
  else {
    if (uVar4 < 0x19) {
      uVar4 = 0;
      uVar6 = (param_1 & 0x3ff | 0x400) >> (9 - ((param_1 & 0xffff) >> 10) & 0xf);
      uVar3 = 0;
      uVar5 = 0;
    }
    else {
      local_28[0] = param_1 & 0x3ff | 0x400;
      local_28[3] = 0;
      local_28[1] = 0;
      local_28[2] = 0;
      uVar6 = uVar4 + 0x67 & 0x1f;
      uVar3 = uVar6 ^ 0x1f;
      iVar2 = -(uVar4 + 0x67 >> 3 & 0xc);
      uVar5 = *(uint *)((int)local_28 + iVar2 + 8);
      uVar7 = *(uint *)((int)local_28 + iVar2 + 4);
      uVar4 = *(int *)((int)local_28 + iVar2 + 0xc) << uVar6 | (uVar5 >> 1) >> uVar3;
      uVar5 = uVar5 << uVar6 | (uVar7 >> 1) >> uVar3;
      uVar3 = (*(uint *)((int)local_28 + iVar2) >> 1) >> uVar3 | uVar7 << uVar6;
      uVar6 = *(uint *)((int)local_28 + iVar2) << uVar6;
    }
    if (0x7fffffff < (uint)(int)(short)param_1) {
      bVar8 = uVar6 == 0;
      uVar6 = -uVar6;
      bVar1 = -uVar3 < (uint)bVar8;
      uVar3 = -(uint)!bVar8 - uVar3;
      uVar7 = -uVar5;
      uVar5 = -(uint)!bVar1 - uVar5;
      uVar4 = -(uint)(bVar1 <= uVar7) - uVar4;
    }
  }
  *param_2 = uVar6;
  param_2[1] = uVar3;
  param_2[2] = uVar5;
  param_2[3] = uVar4;
  return;
}

