
uint FUN_14002c800(longlong param_1)

{
  longlong lVar1;
  uint uVar2;
  undefined8 **ppuVar3;
  longlong *plVar4;
  undefined8 *local_18;
  
  ppuVar3 = &local_18;
  if (*(char *)(param_1 + 0x17) != '\0') {
    return 0;
  }
  if (*(int *)(param_1 + 0x20) == 0) {
    return 0;
  }
  plVar4 = (longlong *)0x0;
  uVar2 = (**(code **)(param_1 + 0x108))(param_1,1);
  if (uVar2 == 0) {
    lVar1 = local_18[5];
    if (((*(byte *)((longlong)local_18 + 0x34) & 4) == 0) ||
       (*(uint *)(lVar1 + 0x20) < *(uint *)(local_18 + 6))) {
      uVar2 = *(uint *)(lVar1 + 0x30);
      if (uVar2 != 0) goto LAB_14002c85d;
      if (*(uint *)(lVar1 + 0xc0) < *(uint *)(lVar1 + 0xb8)) {
        uVar2 = FUN_14002c000((longlong)local_18);
      }
      else {
        uVar2 = FUN_14002c390((longlong)local_18,lVar1,ppuVar3,plVar4);
      }
LAB_14002c8e0:
      if (uVar2 != 0) goto LAB_14002c83d;
      if (local_18 != (undefined8 *)0x0) goto LAB_14002c8f1;
      local_18 = (undefined8 *)0x0;
    }
    else {
      if (*(int *)(lVar1 + 0x80) != 0) {
        uVar2 = FUN_1400225b0((longlong)local_18);
        goto LAB_14002c8e0;
      }
LAB_14002c8f1:
      uVar2 = *(uint *)(local_18[5] + 0x88);
      uVar2 = (uVar2 >> 0x18 | (uVar2 & 0xff0000) >> 8 | (uVar2 & 0xff00) << 8 | uVar2 << 0x18) + 1;
      uVar2 = uVar2 >> 0x18 | (uVar2 & 0xff0000) >> 8 | (uVar2 & 0xff00) << 8 | uVar2 * 0x1000000;
      *(uint *)(local_18[1] + 0x18) = uVar2;
      *(uint *)(local_18[1] + 0x5c) = uVar2;
      *(undefined4 *)(local_18[1] + 0x60) = 0x48572e00;
    }
    *(undefined1 *)(param_1 + 0x17) = 1;
    uVar2 = 0;
  }
LAB_14002c83d:
  if (local_18 == (undefined8 *)0x0) {
    return uVar2;
  }
LAB_14002c85d:
  if ((*(byte *)((longlong)local_18 + 0x34) & 0x20) == 0) {
    FUN_1400208a0(local_18);
  }
  else {
    lVar1 = local_18[5];
    *(int *)(lVar1 + 0x98) = *(int *)(lVar1 + 0x98) + -1;
    local_18[4] = *(undefined8 *)(lVar1 + 0xa8);
    *(undefined8 **)(lVar1 + 0xa8) = local_18;
    (**(code **)(**(longlong **)(lVar1 + 0x48) + 0x90))
              (*(longlong **)(lVar1 + 0x48),
               (ulonglong)(*(int *)(local_18 + 6) - 1) * *(longlong *)(lVar1 + 0xc0),local_18[1]);
  }
  return uVar2;
}

