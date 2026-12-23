
undefined8 * FUN_1400b4280(longlong param_1,undefined8 *param_2)

{
  int *piVar1;
  char *pcVar2;
  int *piVar3;
  char *pcVar4;
  undefined8 *puVar5;
  
  if (param_2 == (undefined8 *)0x0) {
    puVar5 = (undefined8 *)0x0;
  }
  else {
    pcVar2 = (char *)0x0;
    piVar1 = (int *)FUN_14007f0d0(param_1,(int *)*param_2,0);
    if ((char *)param_2[1] != (char *)0x0) {
      pcVar2 = FUN_14007fd20(param_1,(char *)param_2[1],0,(undefined8 *)0x0);
    }
    pcVar4 = (char *)0x0;
    piVar3 = (int *)FUN_14007f0d0(param_1,(int *)param_2[2],0);
    if ((char *)param_2[3] != (char *)0x0) {
      pcVar4 = FUN_14007fd20(param_1,(char *)param_2[3],0,(undefined8 *)0x0);
    }
    puVar5 = FUN_1400b4280(param_1,(undefined8 *)param_2[4]);
    puVar5 = FUN_140068690(param_1,piVar1,pcVar2,piVar3,pcVar4,puVar5);
  }
  return puVar5;
}

