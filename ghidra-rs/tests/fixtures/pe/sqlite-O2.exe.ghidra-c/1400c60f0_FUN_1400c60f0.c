
void FUN_1400c60f0(undefined8 *param_1,undefined8 param_2,undefined8 *param_3)

{
  ushort uVar1;
  double *pdVar2;
  longlong *plVar3;
  double dVar4;
  bool bVar5;
  undefined4 uVar6;
  undefined4 uVar7;
  
  pdVar2 = (double *)*param_3;
  uVar1 = *(ushort *)(pdVar2 + 1);
  if ((&DAT_1400fd450)[uVar1 & 0x3f] == '\x05') {
    plVar3 = (longlong *)*param_1;
    if ((*(byte *)((longlong)plVar3 + 9) & 0x24) == 0) {
      *(undefined2 *)(plVar3 + 1) = 1;
      return;
    }
    FUN_140032c20(plVar3);
    return;
  }
  if ((&DAT_1400fd450)[uVar1 & 0x3f] != '\x01') {
    if ((uVar1 & 8) == 0) {
      if ((uVar1 & 0x24) == 0) {
        if ((uVar1 & 0x12) == 0) {
          dVar4 = 0.0;
        }
        else {
          dVar4 = FUN_140033c00((longlong)pdVar2);
        }
      }
      else {
        dVar4 = (double)(longlong)*pdVar2;
      }
    }
    else {
      dVar4 = *pdVar2;
    }
    uVar6 = SUB84(dVar4,0);
    uVar7 = (undefined4)((ulonglong)-dVar4 >> 0x20);
    if (-dVar4 <= dVar4) {
      uVar7 = (undefined4)((ulonglong)dVar4 >> 0x20);
    }
    plVar3 = (longlong *)*param_1;
    if ((*(byte *)((longlong)plVar3 + 9) & 0x24) == 0) {
      *(undefined2 *)(plVar3 + 1) = 1;
      if (NAN((double)CONCAT44(uVar7,uVar6)) || NAN((double)CONCAT44(uVar7,uVar6))) {
        return;
      }
    }
    else {
      FUN_140032c20(plVar3);
      if (NAN((double)CONCAT44(uVar7,uVar6)) || NAN((double)CONCAT44(uVar7,uVar6))) {
        return;
      }
    }
    *plVar3 = CONCAT44(uVar7,uVar6);
    *(undefined2 *)(plVar3 + 1) = 8;
    return;
  }
  if ((uVar1 & 0x24) == 0) {
    if ((uVar1 & 8) == 0) {
      if (((uVar1 & 0x12) == 0) || (pdVar2[2] == 0.0)) {
        dVar4 = 0.0;
        goto LAB_1400c624a;
      }
      dVar4 = (double)FUN_140034180((longlong)pdVar2);
    }
    else {
      dVar4 = (double)FUN_140034140(*pdVar2);
    }
  }
  else {
    dVar4 = *pdVar2;
  }
  if (((longlong)dVar4 < 0) &&
     (bVar5 = SBORROW8(0,(longlong)dVar4), dVar4 = (double)-(longlong)dVar4, bVar5)) {
    *(undefined4 *)((longlong)param_1 + 0x24) = 1;
    FUN_14000d980((longlong *)*param_1,(undefined8 *)"integer overflow",-1,'\x01',
                  (undefined *)0xffffffffffffffff);
    return;
  }
LAB_1400c624a:
  pdVar2 = (double *)*param_1;
  if ((*(byte *)((longlong)pdVar2 + 9) & 0x24) == 0) {
    *pdVar2 = dVar4;
    *(undefined2 *)(pdVar2 + 1) = 4;
    return;
  }
  FUN_140034420((longlong *)pdVar2,(longlong)dVar4);
  return;
}

