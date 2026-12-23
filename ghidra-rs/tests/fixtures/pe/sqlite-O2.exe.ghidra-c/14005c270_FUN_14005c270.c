
undefined8 * FUN_14005c270(longlong *param_1,undefined1 param_2,char *param_3,char *param_4)

{
  uint uVar1;
  undefined8 *puVar2;
  
  puVar2 = FUN_14001cfd0(*param_1,0x48);
  if (puVar2 == (undefined8 *)0x0) {
    if (param_3 != (char *)0x0) {
      FUN_14004fd70(*param_1,param_3);
    }
    if (param_4 != (char *)0x0) {
      FUN_14004fd70(*param_1,param_4);
    }
  }
  else {
    *puVar2 = 0;
    puVar2[1] = 0;
    puVar2[6] = 0;
    puVar2[7] = 0;
    puVar2[4] = 0;
    puVar2[5] = 0;
    puVar2[2] = 0;
    puVar2[3] = 0;
    puVar2[8] = 0;
    *(undefined1 *)puVar2 = param_2;
    *(undefined2 *)((longlong)puVar2 + 0x32) = 0xffff;
    if (param_4 == (char *)0x0) {
      uVar1 = 0;
    }
    else {
      puVar2[3] = param_4;
      uVar1 = *(uint *)(param_4 + 4) & 0x200104;
      *(uint *)((longlong)puVar2 + 4) = uVar1;
    }
    if (param_3 != (char *)0x0) {
      puVar2[2] = param_3;
      *(uint *)((longlong)puVar2 + 4) = uVar1 | *(uint *)(param_3 + 4) & 0x200104;
    }
    FUN_1400bf660((longlong)puVar2);
    if (*(int *)(*param_1 + 0x94) < *(int *)(puVar2 + 5)) {
      FUN_1400117e0(param_1);
    }
  }
  return puVar2;
}

