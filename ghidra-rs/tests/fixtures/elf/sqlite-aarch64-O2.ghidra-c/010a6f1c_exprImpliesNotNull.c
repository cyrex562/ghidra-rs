
bool exprImpliesNotNull(undefined8 param_1,undefined1 *param_2,char *param_3,undefined4 param_4,
                       int param_5)

{
  bool bVar1;
  int iVar2;
  long lVar3;
  
  iVar2 = sqlite3ExprCompare();
  while (iVar2 != 0) {
    bVar1 = false;
    switch(*param_2) {
    case 0x13:
    case 0x71:
      goto switchD_010a6f98_caseD_13;
    default:
      goto switchD_010a6f98_caseD_14;
    case 0x30:
      if (param_5 != 0) {
        return false;
      }
      lVar3 = *(long *)(param_2 + 0x20);
      iVar2 = exprImpliesNotNull(param_1,*(undefined8 *)(lVar3 + 8),param_3,param_4,1);
      if (iVar2 != 0) {
        return true;
      }
      param_5 = 1;
      iVar2 = exprImpliesNotNull(param_1,*(undefined8 *)(lVar3 + 0x20),param_3,param_4,1);
      if (iVar2 != 0) {
        return true;
      }
      break;
    case 0x31:
      if ((param_5 != 0) && (((byte)param_2[5] >> 3 & 1) != 0)) {
        return false;
      }
      goto switchD_010a6f98_caseD_13;
    case 0x34:
    case 0x35:
    case 0x36:
    case 0x37:
    case 0x38:
    case 0x39:
    case 0x67:
    case 0x68:
    case 0x69:
    case 0x6a:
    case 0x6b:
    case 0x6f:
      param_5 = 1;
    case 0x66:
    case 0x6c:
    case 0x6d:
    case 0x6e:
      iVar2 = exprImpliesNotNull(param_1,*(undefined8 *)(param_2 + 0x18),param_3,param_4,param_5);
      if (iVar2 != 0) {
        return true;
      }
      break;
    case 0x70:
    case 0xac:
    case 0xad:
    case 0xb4:
      break;
    case 0xae:
      if (param_5 != 0) {
        return false;
      }
      if (param_2[2] != '-') {
        return false;
      }
switchD_010a6f98_caseD_13:
      param_5 = 1;
    }
    param_2 = *(undefined1 **)(param_2 + 0x10);
    iVar2 = sqlite3ExprCompare(param_1,param_2,param_3,param_4);
  }
  bVar1 = *param_3 != 'x';
switchD_010a6f98_caseD_14:
  return bVar1;
}

