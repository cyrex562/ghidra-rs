
void renameColumnIdlistNames_part_0_isra_0
               (long param_1,long *param_2,long *param_3,int param_4,long param_5)

{
  long *plVar1;
  long *plVar2;
  byte bVar3;
  long *plVar4;
  long lVar5;
  long lVar6;
  
  if (param_4 < 1) {
    return;
  }
  plVar2 = param_3 + (long)param_4 * 2;
  do {
    lVar6 = *param_3;
    if (lVar6 != 0) {
      if (param_5 != 0) {
LAB_00410a60:
        lVar5 = 0;
        do {
          bVar3 = *(byte *)(lVar6 + lVar5);
          if (bVar3 == *(byte *)(param_5 + lVar5)) {
            if (bVar3 == 0) goto code_r0x00410aa2;
          }
          else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[*(byte *)(param_5 + lVar5)])
          goto LAB_00410b30;
          lVar5 = lVar5 + 1;
        } while( true );
      }
      do {
        if (param_3 + 2 == plVar2) {
          return;
        }
        param_3 = param_3 + 4;
        if (param_3 == plVar2) {
          return;
        }
      } while (*param_3 != 0);
    }
LAB_00410afd:
    param_3 = param_3 + 2;
    if (param_3 == plVar2) {
      return;
    }
  } while( true );
code_r0x00410aa2:
  plVar1 = (long *)(param_1 + 0x188);
  for (plVar4 = *(long **)(param_1 + 0x188); plVar4 != (long *)0x0; plVar4 = (long *)plVar4[3]) {
    if (*plVar4 == lVar6) {
      *plVar1 = plVar4[3];
      plVar4[3] = *param_2;
      *(int *)(param_2 + 1) = (int)param_2[1] + 1;
      *param_2 = (long)plVar4;
      if (plVar2 == param_3 + 2) {
        return;
      }
      goto LAB_00410af1;
    }
    plVar1 = plVar4 + 3;
  }
LAB_00410b30:
  if (plVar2 == param_3 + 2) {
    return;
  }
LAB_00410af1:
  param_3 = param_3 + 2;
  lVar6 = *param_3;
  if (lVar6 == 0) goto LAB_00410afd;
  goto LAB_00410a60;
}

