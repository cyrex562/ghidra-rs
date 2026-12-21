
void __cdecl FUN_1002f6e0(uint *param_1,uint param_2)

{
  char cVar1;
  byte bVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  int iVar6;
  uint local_30 [8];
  
  uVar3 = param_2 >> 0x17 & 0xff;
  if (uVar3 < 0x7f || (int)param_2 < 0) {
    local_30[0] = 0;
  }
  else {
    if (uVar3 == 0xff) {
      local_30[0] = 0xffffffff;
      uVar5 = 0xffffffff;
      uVar3 = 0xffffffff;
      uVar4 = 0xffffffff;
      goto LAB_1002f7a0;
    }
    local_30[0] = param_2 & 0x7fffff | 0x800000;
    cVar1 = (char)(param_2 >> 0x17);
    if (0x95 < uVar3) {
      bVar2 = cVar1 + 0x6a;
      local_30[3] = 0;
      local_30[2] = 0;
      local_30[1] = 0;
      iVar6 = (int)(char)-(bVar2 >> 3 & 0xc);
      uVar3 = *(uint *)((int)local_30 + iVar6 + 8);
      uVar5 = *(uint *)((int)local_30 + iVar6 + 4);
      uVar4 = *(int *)((int)local_30 + iVar6 + 0xc) << (bVar2 & 0x1f) |
              uVar3 >> 0x20 - (bVar2 & 0x1f);
      uVar3 = uVar3 << (bVar2 & 0x1f) | uVar5 >> 0x20 - (bVar2 & 0x1f);
      uVar5 = uVar5 << (bVar2 & 0x1f) | *(uint *)((int)local_30 + iVar6) >> 0x20 - (bVar2 & 0x1f);
      local_30[0] = *(uint *)((int)local_30 + iVar6) << (bVar2 & 0x1f);
      goto LAB_1002f7a0;
    }
    local_30[0] = local_30[0] >> (0x16U - cVar1 & 0x1f);
  }
  uVar5 = 0;
  uVar3 = 0;
  uVar4 = 0;
LAB_1002f7a0:
  *param_1 = local_30[0];
  param_1[1] = uVar5;
  param_1[2] = uVar3;
  param_1[3] = uVar4;
  return;
}

