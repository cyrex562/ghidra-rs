
void sqlite3HaltConstraint
               (long *param_1,undefined4 param_2,int param_3,undefined8 param_4,char param_5,
               ushort param_6)

{
  long lVar1;
  int iVar2;
  long *plVar3;
  long lVar4;
  long lVar5;
  
  lVar5 = param_1[2];
  if (lVar5 == 0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    lVar5 = sqlite3VdbeCreate();
  }
  if (param_3 == 2) {
    plVar3 = (long *)param_1[0x14];
    if ((long *)param_1[0x14] == (long *)0x0) {
      plVar3 = param_1;
    }
    *(undefined1 *)((long)plVar3 + 0x21) = 1;
  }
  iVar2 = *(int *)(lVar5 + 0x98);
  if (iVar2 < *(int *)(lVar5 + 0x9c)) {
    *(int *)(lVar5 + 0x98) = iVar2 + 1;
    lVar4 = (long)iVar2;
    lVar1 = *(long *)(lVar5 + 0x90);
    *(undefined4 *)(lVar1 + 4 + lVar4 * 0x18) = param_2;
    *(int *)(lVar1 + 8 + lVar4 * 0x18) = param_3;
    *(undefined4 *)(lVar1 + 0xc + lVar4 * 0x18) = 0;
    *(undefined8 *)(lVar1 + 0x10 + lVar4 * 0x18) = 0;
    *(undefined4 *)(lVar1 + lVar4 * 0x18) = 0x45;
  }
  else {
    iVar2 = growOp3(lVar5,0x45,param_2,param_3,0);
  }
  sqlite3VdbeChangeP4(lVar5,iVar2,param_4,(int)param_5);
  if (0 < *(int *)(lVar5 + 0x98)) {
    *(ushort *)(*(long *)(lVar5 + 0x90) + ((long)*(int *)(lVar5 + 0x98) * 3 + -3) * 8 + 2) =
         param_6 & 0xff;
  }
  return;
}

