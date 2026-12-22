
undefined8 renameColumnExprCb(long *param_1,char *param_2)

{
  undefined8 *puVar1;
  long lVar2;
  undefined8 *puVar3;
  undefined8 *puVar4;
  
  puVar1 = (undefined8 *)param_1[5];
  if (*param_2 == 'M') {
    if ((((int)*(short *)(param_2 + 0x30) == *(int *)((long)puVar1 + 0xc)) &&
        (lVar2 = *param_1, *(long *)(lVar2 + 0xa8) == puVar1[2])) &&
       (puVar3 = *(undefined8 **)(lVar2 + 0x188), puVar3 != (undefined8 *)0x0)) {
      puVar4 = (undefined8 *)(lVar2 + 0x188);
      do {
        if (param_2 == (char *)*puVar3) goto LAB_00422e12;
        puVar4 = puVar3 + 3;
        puVar3 = (undefined8 *)puVar3[3];
      } while (puVar3 != (undefined8 *)0x0);
    }
  }
  else if (((*param_2 == -0x5a) && ((int)*(short *)(param_2 + 0x30) == *(int *)((long)puVar1 + 0xc))
           ) && (((param_2[7] & 3U) == 0 && (puVar1[2] == *(long *)(param_2 + 0x40))))) {
    puVar3 = *(undefined8 **)(*param_1 + 0x188);
    if (puVar3 != (undefined8 *)0x0) {
      puVar4 = (undefined8 *)(*param_1 + 0x188);
      do {
        if (param_2 == (char *)*puVar3) {
LAB_00422e12:
          *puVar4 = puVar3[3];
          puVar3[3] = *puVar1;
          *(int *)(puVar1 + 1) = *(int *)(puVar1 + 1) + 1;
          *puVar1 = puVar3;
          return 0;
        }
        puVar4 = puVar3 + 3;
        puVar3 = (undefined8 *)puVar3[3];
      } while (puVar3 != (undefined8 *)0x0);
    }
  }
  return 0;
}

