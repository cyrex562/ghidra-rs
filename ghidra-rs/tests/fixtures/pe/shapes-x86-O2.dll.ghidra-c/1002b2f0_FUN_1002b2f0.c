
void __cdecl FUN_1002b2f0(int *param_1,uint param_2,uint param_3)

{
  uint uVar1;
  byte bVar2;
  uint uVar3;
  byte bVar4;
  uint uVar5;
  int iVar6;
  int iVar7;
  uint local_30 [8];
  
  if (param_2 == 0 && param_3 == 0) {
    iVar7 = 0;
    uVar3 = 0;
    uVar5 = 0;
    iVar6 = 0;
  }
  else {
    iVar6 = 0x1f;
    if (param_2 != 0) {
      for (; param_2 >> iVar6 == 0; iVar6 = iVar6 + -1) {
      }
    }
    iVar7 = 0x1f;
    if (param_3 != 0) {
      for (; param_3 >> iVar7 == 0; iVar7 = iVar7 + -1) {
      }
    }
    local_30[0] = param_2;
    local_30[1] = param_3;
    local_30[3] = 0;
    local_30[2] = 0;
    bVar4 = (byte)iVar6 ^ 0x1f | 0x20;
    if (param_3 != 0) {
      bVar4 = (byte)iVar7 ^ 0x1f;
    }
    bVar2 = 0x70 - (bVar4 ^ 0x3f);
    iVar6 = (int)(char)-(bVar2 >> 3 & 0xc);
    uVar1 = *(uint *)((int)local_30 + iVar6 + 8);
    uVar3 = *(uint *)((int)local_30 + iVar6 + 4);
    uVar5 = uVar1 << (bVar2 & 0x1f) | uVar3 >> 0x20 - (bVar2 & 0x1f);
    uVar3 = uVar3 << (bVar2 & 0x1f) | *(uint *)((int)local_30 + iVar6) >> 0x20 - (bVar2 & 0x1f);
    iVar7 = *(uint *)((int)local_30 + iVar6) << (bVar2 & 0x1f);
    iVar6 = ((bVar4 ^ 0x3f) & 0x7f) * 0x10000 + 0x3fff0000 +
            ((*(int *)((int)local_30 + iVar6 + 0xc) << (bVar2 & 0x1f) |
             uVar1 >> 0x20 - (bVar2 & 0x1f)) ^ 0x10000);
  }
  *param_1 = iVar7;
  param_1[1] = uVar3;
  param_1[2] = uVar5;
  param_1[3] = iVar6;
  return;
}

