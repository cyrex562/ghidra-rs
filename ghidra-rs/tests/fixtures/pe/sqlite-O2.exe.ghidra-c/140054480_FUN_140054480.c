
undefined8 FUN_140054480(undefined8 param_1,longlong *param_2,longlong *param_3,longlong param_4)

{
  undefined8 uVar1;
  undefined8 *puVar2;
  undefined8 uVar3;
  
  uVar1 = FUN_1400020d0(param_1,param_2,param_3,param_4);
  uVar3 = 7;
  if ((int)uVar1 == 0) {
    puVar2 = (undefined8 *)FUN_140002c10(0x28);
    if (puVar2 != (undefined8 *)0x0) {
      puVar2[3] = 0;
      puVar2[4] = 0;
      puVar2[1] = 0;
      puVar2[2] = 0;
      *puVar2 = param_1;
      *param_2 = (longlong)puVar2;
      uVar3 = 0;
    }
  }
  return uVar3;
}

