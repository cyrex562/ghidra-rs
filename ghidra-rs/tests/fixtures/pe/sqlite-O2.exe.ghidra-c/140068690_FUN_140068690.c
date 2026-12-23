
undefined8 *
FUN_140068690(longlong param_1,int *param_2,char *param_3,int *param_4,char *param_5,
             undefined8 *param_6)

{
  undefined8 *puVar1;
  
  if (param_1 == 0) {
    puVar1 = (undefined8 *)FUN_140002c10(0x58);
  }
  else {
    puVar1 = FUN_14001cfd0(param_1,0x58);
  }
  if (puVar1 == (undefined8 *)0x0) {
    if (param_2 != (int *)0x0) {
      FUN_140055d40(param_1,param_2);
    }
    if (param_3 != (char *)0x0) {
      FUN_14004fd70(param_1,param_3);
    }
    if (param_4 != (int *)0x0) {
      FUN_140055d40(param_1,param_4);
    }
    if (param_5 != (char *)0x0) {
      FUN_14004fd70(param_1,param_5);
    }
    if (param_6 != (undefined8 *)0x0) {
      FUN_140055b60(param_1,param_6);
    }
  }
  else {
    puVar1[9] = 0;
    puVar1[10] = 0;
    *(undefined8 *)((longlong)puVar1 + 0x39) = 0;
    *(undefined8 *)((longlong)puVar1 + 0x41) = 0;
    *(undefined8 *)((longlong)puVar1 + 0x29) = 0;
    *(undefined8 *)((longlong)puVar1 + 0x31) = 0;
    *puVar1 = param_2;
    puVar1[1] = param_3;
    puVar1[2] = param_4;
    puVar1[3] = param_5;
    *(bool *)(puVar1 + 5) = param_4 != (int *)0x0;
    puVar1[4] = param_6;
  }
  return puVar1;
}

