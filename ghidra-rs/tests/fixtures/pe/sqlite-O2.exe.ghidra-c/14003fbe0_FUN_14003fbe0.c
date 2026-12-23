
undefined8 FUN_14003fbe0(double *param_1,byte param_2,char param_3)

{
  uint uVar1;
  uint uVar2;
  undefined8 uVar3;
  ushort uVar4;
  double dVar5;
  
  uVar4 = *(ushort *)(param_1 + 1);
  if ((uVar4 & 1) != 0) {
    return 0;
  }
  if (param_2 - 0x41 < 5) {
    switch((uint)param_2) {
    case 0x41:
      if ((uVar4 & 0x10) == 0) {
        if ((uVar4 & 0x2c) != 0 && (char)((uVar4 & 2) >> 1) == '\0') {
          FUN_140033360((ulonglong *)param_1,param_3,'\x01');
          uVar4 = *(ushort *)(param_1 + 1);
        }
        *(ushort *)(param_1 + 1) = uVar4 & 0xffd3;
        if ((uVar4 & 2) == 0) {
          return 0;
        }
        uVar4 = uVar4 & 0x3e40 | 0x10;
      }
      else {
        uVar4 = uVar4 & 0x3e50;
      }
      break;
    case 0x42:
      goto switchD_14003fc1b_caseD_42;
    case 0x43:
      FUN_140045a90(param_1);
      return 0;
    case 0x44:
      if ((uVar4 & 0x24) == 0) {
        if ((uVar4 & 8) == 0) {
          if (((uVar4 & 0x12) == 0) || (param_1[2] == 0.0)) {
            dVar5 = 0.0;
          }
          else {
            dVar5 = (double)FUN_140034180((longlong)param_1);
            uVar4 = *(ushort *)(param_1 + 1);
          }
        }
        else {
          dVar5 = (double)FUN_140034140(*param_1);
        }
      }
      else {
        dVar5 = *param_1;
      }
      *param_1 = dVar5;
      uVar4 = uVar4 & 0x3e40 | 4;
      break;
    case 0x45:
      if ((uVar4 & 8) == 0) {
        if ((uVar4 & 0x24) == 0) {
          if ((uVar4 & 0x12) == 0) {
            dVar5 = 0.0;
          }
          else {
            dVar5 = FUN_140033c00((longlong)param_1);
            uVar4 = *(ushort *)(param_1 + 1);
          }
        }
        else {
          dVar5 = (double)(longlong)*param_1;
        }
      }
      else {
        dVar5 = *param_1;
      }
      *param_1 = dVar5;
      uVar4 = uVar4 & 0x3e40 | 8;
    }
    *(ushort *)(param_1 + 1) = uVar4;
  }
  else {
switchD_14003fc1b_caseD_42:
    uVar1 = uVar4 >> 3 & 2;
    uVar2 = uVar1 | uVar4;
    *(short *)(param_1 + 1) = (short)uVar2;
    if ((uVar4 & 0x2c) != 0 && (char)((uVar1 | uVar4 & 2) >> 1) == '\0') {
      FUN_140033360((ulonglong *)param_1,param_3,'\x01');
      uVar2 = (uint)*(ushort *)(param_1 + 1);
    }
    *(ushort *)(param_1 + 1) = (ushort)uVar2 & 0xbfc3;
    if (((uVar2 & 2) != 0) && (param_3 != *(char *)((longlong)param_1 + 10))) {
      uVar3 = FUN_140033500((longlong *)param_1,param_3);
      return uVar3;
    }
  }
  return 0;
}

