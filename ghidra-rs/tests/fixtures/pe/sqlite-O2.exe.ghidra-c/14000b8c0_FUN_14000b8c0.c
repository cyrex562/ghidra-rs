
uint FUN_14000b8c0(undefined8 *param_1,int param_2,undefined8 param_3,longlong *param_4)

{
  longlong lVar1;
  longlong lVar2;
  longlong lVar3;
  longlong lVar4;
  uint uVar5;
  uint uVar6;
  
  uVar6 = (uint)param_3;
  lVar1 = param_1[1];
  *(undefined8 *)(lVar1 + 8) = *param_1;
  lVar2 = *(longlong *)(*(longlong *)(lVar1 + 0x18) + 0x50);
  lVar3 = *(longlong *)(*(longlong *)(lVar1 + 0x18) + 0x70);
  lVar4 = *(longlong *)(lVar3 + 0x28);
  if (((*(byte *)(lVar3 + 0x34) & 4) == 0) || (*(uint *)(lVar4 + 0x20) < *(uint *)(lVar3 + 0x30))) {
    if (*(uint *)(lVar4 + 0x30) != 0) {
      return *(uint *)(lVar4 + 0x30);
    }
    if (*(uint *)(lVar4 + 0xc0) < *(uint *)(lVar4 + 0xb8)) {
      uVar5 = FUN_14002c000(lVar3);
    }
    else {
      uVar5 = FUN_14002c390(lVar3,lVar4,param_3,param_4);
    }
  }
  else {
    if (*(int *)(lVar4 + 0x80) == 0) goto LAB_14000b93a;
    uVar5 = FUN_1400225b0(lVar3);
  }
  if (uVar5 != 0) {
    return uVar5;
  }
LAB_14000b93a:
  *(uint *)(lVar2 + 0x24 + (longlong)param_2 * 4) =
       uVar6 >> 0x18 | (uVar6 & 0xff0000) >> 8 | (uVar6 & 0xff00) << 8 | uVar6 << 0x18;
  if (param_2 == 7) {
    *(char *)(lVar1 + 0x22) = (char)param_3;
  }
  return 0;
}

