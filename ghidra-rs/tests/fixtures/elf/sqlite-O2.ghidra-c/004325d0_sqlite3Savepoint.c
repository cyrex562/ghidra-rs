
void sqlite3Savepoint(long *param_1,uint param_2,undefined8 *param_3)

{
  long lVar1;
  int iVar2;
  long lVar3;
  long lVar4;
  long lVar5;
  
  lVar3 = sqlite3DbStrNDup(*param_1,*param_3,*(undefined4 *)(param_3 + 1));
  sqlite3Dequote(lVar3);
  if (lVar3 == 0) {
    return;
  }
  lVar4 = param_1[2];
  if (lVar4 == 0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    lVar4 = sqlite3VdbeCreate(param_1);
    if (lVar4 == 0) goto LAB_00432633;
  }
  iVar2 = sqlite3AuthCheck(param_1,0x20,(&az_62)[(int)param_2],lVar3,0);
  if (iVar2 == 0) {
    iVar2 = *(int *)(lVar4 + 0x98);
    if (iVar2 < *(int *)(lVar4 + 0x9c)) {
      *(int *)(lVar4 + 0x98) = iVar2 + 1;
      lVar5 = (long)iVar2;
      lVar1 = *(long *)(lVar4 + 0x90);
      *(undefined4 *)(lVar1 + 0xc + lVar5 * 0x18) = 0;
      *(undefined8 *)(lVar1 + 0x10 + lVar5 * 0x18) = 0;
      *(undefined4 *)(lVar1 + lVar5 * 0x18) = 0;
      *(ulong *)(lVar1 + 4 + lVar5 * 0x18) = (ulong)param_2;
    }
    else {
      iVar2 = growOp3(lVar4,0,param_2,0,0);
    }
    sqlite3VdbeChangeP4(lVar4,iVar2,lVar3,0xfffffff9);
    return;
  }
LAB_00432633:
  sqlite3DbFreeNN(*param_1,lVar3);
  return;
}

