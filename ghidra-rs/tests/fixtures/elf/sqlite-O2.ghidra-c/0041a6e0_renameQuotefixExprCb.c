
undefined8 renameQuotefixExprCb(long *param_1,char *param_2)

{
  undefined8 *puVar1;
  undefined8 *puVar2;
  undefined8 *puVar3;
  
  if ((*param_2 == 't') && ((param_2[4] & 0x40U) != 0)) {
    puVar2 = *(undefined8 **)(*param_1 + 0x188);
    if (puVar2 != (undefined8 *)0x0) {
      puVar3 = (undefined8 *)(*param_1 + 0x188);
      do {
        if (param_2 == (char *)*puVar2) {
          puVar1 = (undefined8 *)param_1[5];
          if (puVar1 == (undefined8 *)0x0) {
            return 0;
          }
          *puVar3 = puVar2[3];
          puVar2[3] = *puVar1;
          *(int *)(puVar1 + 1) = *(int *)(puVar1 + 1) + 1;
          *puVar1 = puVar2;
          return 0;
        }
        puVar3 = puVar2 + 3;
        puVar2 = (undefined8 *)puVar2[3];
      } while (puVar2 != (undefined8 *)0x0);
    }
  }
  return 0;
}

