
int FUN_1400bef80(longlong *param_1,int param_2,longlong param_3)

{
  longlong lVar1;
  longlong lVar2;
  int iVar3;
  longlong *plVar4;
  longlong *plVar5;
  
  iVar3 = 0;
  if (((*(byte *)(param_3 + 0x30) & 8) != 0) &&
     (lVar1 = *param_1, (*(byte *)(lVar1 + 0x2c) & 4) == 0)) {
    plVar5 = (longlong *)param_1[0x14];
    if ((longlong *)param_1[0x14] == (longlong *)0x0) {
      plVar5 = param_1;
    }
    lVar2 = *(longlong *)
             (*(longlong *)(*(longlong *)(lVar1 + 0x20) + 0x18 + (longlong)param_2 * 0x20) + 0x68);
    if ((((lVar2 == 0) || ((*(byte *)(lVar2 + 0x30) & 0x80) != 0)) ||
        (*(char *)(lVar2 + 0x3f) == '\x01')) || (*(short *)(lVar2 + 0x36) != 2)) {
      *(int *)(param_1 + 6) = (int)param_1[6] + 1;
      *(undefined4 *)(param_1 + 3) = 0x20b;
    }
    else {
      plVar4 = plVar5 + 0x13;
      do {
        plVar4 = (longlong *)*plVar4;
        if (plVar4 == (longlong *)0x0) {
          plVar4 = FUN_14001cfd0(lVar1,0x18);
          FUN_1400896f0(plVar5,FUN_140001fc0,(longlong)plVar4);
          if (*(char *)(*param_1 + 99) == '\0') {
            *plVar4 = plVar5[0x13];
            plVar5[0x13] = (longlong)plVar4;
            plVar4[1] = param_3;
            *(int *)(plVar4 + 2) = param_2;
            lVar1 = plVar5[7];
            iVar3 = (int)lVar1 + 2;
            *(int *)((longlong)plVar4 + 0x14) = iVar3;
            *(int *)(plVar5 + 7) = (int)lVar1 + 4;
            return iVar3;
          }
          return 0;
        }
      } while (plVar4[1] != param_3);
      iVar3 = *(int *)((longlong)plVar4 + 0x14);
    }
  }
  return iVar3;
}

