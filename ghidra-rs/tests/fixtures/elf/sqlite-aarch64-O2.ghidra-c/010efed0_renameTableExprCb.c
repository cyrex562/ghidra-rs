
undefined8 renameTableExprCb(long *param_1,char *param_2)

{
  int iVar1;
  long *plVar2;
  undefined8 *puVar3;
  undefined8 *puVar4;
  undefined8 *puVar5;
  undefined8 uVar6;
  
  if ((*param_2 == -0x5a) && ((param_2[7] & 3U) == 0)) {
    puVar3 = (undefined8 *)param_1[5];
    plVar2 = (long *)(param_2 + 0x40);
    if (puVar3[2] == *plVar2) {
      puVar4 = *(undefined8 **)(*param_1 + 0x188);
      if (puVar4 != (undefined8 *)0x0) {
        if ((long *)*puVar4 == plVar2) {
          puVar5 = (undefined8 *)(*param_1 + 0x188);
        }
        else {
          do {
            puVar5 = puVar4;
            puVar4 = (undefined8 *)puVar5[3];
            if (puVar4 == (undefined8 *)0x0) {
              return 0;
            }
          } while ((long *)*puVar4 != plVar2);
          if (puVar3 == (undefined8 *)0x0) {
            return 0;
          }
          puVar5 = puVar5 + 3;
        }
        *puVar5 = puVar4[3];
        iVar1 = *(int *)(puVar3 + 1);
        uVar6 = *puVar3;
        *puVar3 = puVar4;
        puVar4[3] = uVar6;
        *(int *)(puVar3 + 1) = iVar1 + 1;
        return 0;
      }
    }
  }
  return 0;
}

