
void __cdecl FUN_1002ccf0(int *param_1,uint param_2,uint param_3)

{
  int iVar1;
  uint uVar2;
  byte bVar3;
  byte bVar4;
  uint uVar5;
  uint uVar6;
  int iVar7;
  uint local_30 [8];
  
  if (param_2 == 0 && param_3 == 0) {
    iVar7 = 0;
    uVar6 = 0;
    uVar2 = 0;
    uVar5 = 0;
  }
  else {
    uVar2 = (int)param_3 >> 0x1f;
    local_30[0] = (param_2 ^ uVar2) - uVar2;
    local_30[1] = ((param_3 ^ uVar2) - uVar2) - (uint)((param_2 ^ uVar2) < uVar2);
    iVar7 = 0x1f;
    if (local_30[0] != 0) {
      for (; local_30[0] >> iVar7 == 0; iVar7 = iVar7 + -1) {
      }
    }
    iVar1 = 0x1f;
    if (local_30[1] != 0) {
      for (; local_30[1] >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    local_30[3] = 0;
    local_30[2] = 0;
    bVar4 = (byte)iVar7 ^ 0x1f | 0x20;
    if (local_30[1] != 0) {
      bVar4 = (byte)iVar1 ^ 0x1f;
    }
    bVar3 = 0x70 - (bVar4 ^ 0x3f);
    iVar7 = (int)(char)-(bVar3 >> 3 & 0xc);
    uVar5 = *(uint *)((int)local_30 + iVar7 + 8);
    uVar6 = *(uint *)((int)local_30 + iVar7 + 4);
    uVar2 = uVar5 << (bVar3 & 0x1f) | uVar6 >> 0x20 - (bVar3 & 0x1f);
    uVar5 = ((bVar4 ^ 0x3f) & 0x7f) * 0x10000 + 0x3fff0000 +
            ((*(int *)((int)local_30 + iVar7 + 0xc) << (bVar3 & 0x1f) |
             uVar5 >> 0x20 - (bVar3 & 0x1f)) ^ 0x10000) | param_3 & 0x80000000;
    uVar6 = uVar6 << (bVar3 & 0x1f) | *(uint *)((int)local_30 + iVar7) >> 0x20 - (bVar3 & 0x1f);
    iVar7 = *(uint *)((int)local_30 + iVar7) << (bVar3 & 0x1f);
  }
  *param_1 = iVar7;
  param_1[1] = uVar6;
  param_1[2] = uVar2;
  param_1[3] = uVar5;
  return;
}

