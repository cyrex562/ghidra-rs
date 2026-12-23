
void FUN_1400c7490(undefined8 *param_1,undefined8 param_2,undefined8 *param_3)

{
  double *pdVar1;
  longlong *plVar2;
  int iVar3;
  double dVar4;
  double dVar5;
  
  pdVar1 = (double *)*param_3;
  dVar4 = pdVar1[1];
  if (((ulonglong)dVar4 & 0x24) == 0) {
    if (((ulonglong)dVar4 & 8) == 0) {
      if ((((ulonglong)dVar4 & 0x12) == 0) || (pdVar1[2] == 0.0)) {
        dVar4 = 0.0;
      }
      else {
        dVar4 = (double)FUN_140034180((longlong)pdVar1);
      }
    }
    else {
      dVar4 = (double)FUN_140034140(*pdVar1);
    }
  }
  else {
    dVar4 = *pdVar1;
  }
  dVar5 = 0.0;
  if (0 < (longlong)dVar4) {
    dVar5 = dVar4;
  }
  plVar2 = (longlong *)*param_1;
  if ((ulonglong)(longlong)*(int *)(plVar2[5] + 0x88) < (ulonglong)dVar5) {
    *(undefined4 *)((longlong)param_1 + 0x24) = 0x12;
    if ((*(byte *)(plVar2 + 1) & 1) != 0) {
      FUN_14000d980(plVar2,(undefined8 *)"string or blob too big",-1,'\x01',(undefined *)0x0);
    }
  }
  else {
    if (((*(byte *)((longlong)plVar2 + 9) & 0x24) != 0) || ((int)plVar2[4] != 0)) {
      FUN_140032b50(plVar2);
    }
    *(undefined2 *)(plVar2 + 1) = 0x4010;
    iVar3 = 0;
    if (0 < SUB84(dVar5,0)) {
      iVar3 = SUB84(dVar5,0);
    }
    *(undefined4 *)((longlong)plVar2 + 0xc) = 0;
    *(int *)plVar2 = iVar3;
    *(undefined1 *)((longlong)plVar2 + 10) = 1;
    plVar2[2] = 0;
  }
  return;
}

