
bool FUN_1400ab1a0(longlong *param_1,byte *param_2,undefined8 param_3,undefined4 param_4)

{
  double dVar1;
  int iVar2;
  longlong lVar3;
  double *pdVar4;
  bool bVar5;
  double *local_18;
  
  local_18 = (double *)0x0;
  if (param_2 != (byte *)0x0) {
    FUN_14007b360(*param_1,param_2,(ulonglong)*(byte *)(*param_1 + 0x60),
                  CONCAT31((int3)((uint)param_4 >> 8),0x43),&local_18);
    pdVar4 = local_18;
    if (local_18 != (double *)0x0) {
      dVar1 = local_18[1];
      if (((ulonglong)dVar1 & 0x24) == 0) {
        if (((ulonglong)dVar1 & 8) == 0) {
          if ((((ulonglong)dVar1 & 0x12) == 0) || (local_18[2] == 0.0)) {
            iVar2 = 0;
          }
          else {
            lVar3 = FUN_140034180((longlong)local_18);
            iVar2 = (int)lVar3;
          }
        }
        else {
          lVar3 = FUN_140034140(*local_18);
          iVar2 = (int)lVar3;
        }
      }
      else {
        iVar2 = SUB84(*local_18,0);
      }
      bVar5 = 0 < iVar2;
      goto LAB_1400ab220;
    }
  }
  pdVar4 = (double *)0x0;
  bVar5 = false;
LAB_1400ab220:
  FUN_14000d600((longlong *)pdVar4);
  return bVar5;
}

