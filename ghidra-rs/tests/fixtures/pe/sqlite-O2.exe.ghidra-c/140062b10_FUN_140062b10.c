
undefined8 FUN_140062b10(longlong *param_1,undefined8 param_2,undefined8 *param_3)

{
  undefined8 uVar1;
  undefined8 *puVar2;
  
  if (*(char *)((longlong)param_1 + 0x10c) != '\x03') {
    if (*param_1 == 0) {
      puVar2 = (undefined8 *)FUN_140002c10(0x20);
    }
    else {
      puVar2 = FUN_14001cfd0(*param_1,0x20);
    }
    if (puVar2 != (undefined8 *)0x0) {
      puVar2[1] = 0;
      puVar2[2] = 0;
      puVar2[3] = 0;
      *puVar2 = param_2;
      uVar1 = param_3[1];
      puVar2[1] = *param_3;
      puVar2[2] = uVar1;
      puVar2[3] = param_1[0x31];
      param_1[0x31] = (longlong)puVar2;
    }
  }
  return param_2;
}

