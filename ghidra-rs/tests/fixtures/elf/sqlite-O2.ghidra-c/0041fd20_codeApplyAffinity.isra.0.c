
void codeApplyAffinity_isra_0(long param_1,int param_2,int param_3,char *param_4)

{
  int iVar1;
  long lVar2;
  undefined4 uVar3;
  char *pcVar4;
  long lVar5;
  
  if (param_4 != (char *)0x0) {
    if (param_3 < 1) {
      return;
    }
    do {
      if ('A' < *param_4) {
        if (param_3 == 1) goto LAB_0041fd93;
        pcVar4 = param_4 + (long)param_3 + -1;
        goto LAB_0041fd8e;
      }
      param_2 = param_2 + 1;
      param_4 = param_4 + 1;
      param_3 = param_3 + -1;
    } while (param_3 != 0);
  }
  return;
  while( true ) {
    param_3 = param_3 + -1;
    pcVar4 = pcVar4 + -1;
    if (param_3 == 1) break;
LAB_0041fd8e:
    if ('A' < *pcVar4) break;
  }
LAB_0041fd93:
  iVar1 = *(int *)(param_1 + 0x98);
  if (iVar1 < *(int *)(param_1 + 0x9c)) {
    *(int *)(param_1 + 0x98) = iVar1 + 1;
    lVar5 = (long)iVar1;
    lVar2 = *(long *)(param_1 + 0x90);
    *(int *)(lVar2 + 4 + lVar5 * 0x18) = param_2;
    *(int *)(lVar2 + 8 + lVar5 * 0x18) = param_3;
    *(undefined4 *)(lVar2 + 0xc + lVar5 * 0x18) = 0;
    *(undefined8 *)(lVar2 + 0x10 + lVar5 * 0x18) = 0;
    *(undefined4 *)(lVar2 + lVar5 * 0x18) = 0x5e;
    sqlite3VdbeChangeP4(param_1,iVar1,param_4,param_3);
    return;
  }
  uVar3 = growOp3(param_1,0x5e,param_2,param_3,0);
  sqlite3VdbeChangeP4(param_1,uVar3,param_4,param_3);
  return;
}

