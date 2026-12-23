
uint FUN_14000bb90(longlong param_1,undefined8 param_2,undefined8 param_3,longlong *param_4)

{
  longlong lVar1;
  uint uVar2;
  
  lVar1 = *(longlong *)(param_1 + 0x28);
  if (((*(byte *)(param_1 + 0x34) & 4) != 0) &&
     (*(uint *)(param_1 + 0x30) <= *(uint *)(lVar1 + 0x20))) {
    if (*(int *)(lVar1 + 0x80) == 0) {
      return 0;
    }
    uVar2 = FUN_1400225b0(param_1);
    return uVar2;
  }
  if (*(uint *)(lVar1 + 0x30) != 0) {
    return *(uint *)(lVar1 + 0x30);
  }
  if (*(uint *)(lVar1 + 0xc0) < *(uint *)(lVar1 + 0xb8)) {
    uVar2 = FUN_14002c000(param_1);
    return uVar2;
  }
  uVar2 = FUN_14002c390(param_1,lVar1,param_3,param_4);
  return uVar2;
}

