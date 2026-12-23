
undefined8 renameQuotefixExprCb(long *param_1,char *param_2)

{
  int iVar1;
  undefined8 *puVar2;
  undefined8 *puVar3;
  undefined8 *puVar4;
  undefined8 uVar5;
  
  if ((*param_2 == 't') && (((byte)param_2[4] >> 6 & 1) != 0)) {
    puVar2 = *(undefined8 **)(*param_1 + 0x188);
    if (puVar2 != (undefined8 *)0x0) {
      puVar4 = (undefined8 *)param_1[5];
      if ((char *)*puVar2 == param_2) {
        puVar3 = (undefined8 *)(*param_1 + 0x188);
      }
      else {
        do {
          puVar3 = puVar2;
          puVar2 = (undefined8 *)puVar3[3];
          if (puVar2 == (undefined8 *)0x0) {
            return 0;
          }
        } while ((char *)*puVar2 != param_2);
        puVar3 = puVar3 + 3;
      }
      if (puVar4 != (undefined8 *)0x0) {
        *puVar3 = puVar2[3];
        iVar1 = *(int *)(puVar4 + 1);
        uVar5 = *puVar4;
        *puVar4 = puVar2;
        puVar2[3] = uVar5;
        *(int *)(puVar4 + 1) = iVar1 + 1;
        return 0;
      }
    }
  }
  return 0;
}

