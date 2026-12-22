
undefined8 exprNodeIsConstant(long param_1,char *param_2)

{
  ushort uVar1;
  uint uVar2;
  undefined8 uVar3;
  
  uVar1 = *(ushort *)(param_1 + 0x24);
  if (uVar1 == 2) {
    uVar2 = *(uint *)(param_2 + 4);
    if ((uVar2 & 1) == 0) {
      if (*param_2 == ';') goto LAB_0041b328;
      switch(*param_2) {
      case -0x74:
      case -0x5a:
      case -0x59:
      case -0x58:
      case -0x51:
      case -0x4e:
        break;
      default:
        goto switchD_0041b294_caseD_8d;
      case -0x55:
        goto switchD_0041b2ff_caseD_ab;
      }
    }
  }
  else {
    if (*param_2 == ';') {
LAB_0041b328:
      uVar3 = sqlite3ExprIdToTrueFalse(param_2);
      if ((int)uVar3 == 0) {
        if ((param_2[4] & 8U) == 0) {
          if ((uVar1 == 3) && (*(int *)(param_2 + 0x2c) == *(int *)(param_1 + 0x28))) {
            return 0;
          }
        }
        else if (uVar1 != 2) {
          return 0;
        }
        uVar3 = 2;
        *(undefined2 *)(param_1 + 0x24) = 0;
      }
      return uVar3;
    }
    switch(*param_2) {
    case -0x74:
    case -0x51:
    case -0x4e:
      break;
    default:
switchD_0041b294_caseD_8d:
      return 0;
    case -0x65:
      if (uVar1 == 5) {
        *param_2 = 'x';
        return 0;
      }
      if (uVar1 != 4) {
        return 0;
      }
      break;
    case -0x5a:
    case -0x59:
    case -0x58:
      if ((param_2[4] & 8U) != 0) {
        return 0;
      }
      if ((uVar1 == 3) && (*(int *)(param_2 + 0x2c) == *(int *)(param_1 + 0x28))) {
        return 0;
      }
      break;
    case -0x55:
      uVar2 = *(uint *)(param_2 + 4);
      if (uVar1 < 4) {
switchD_0041b2ff_caseD_ab:
        if (((uVar2 & 0x80000) != 0) && ((uVar2 & 0x1000000) == 0)) {
          return 0;
        }
      }
      else if ((uVar2 & 0x1000000) == 0) {
        if (uVar1 == 5) {
          *(uint *)(param_2 + 4) = uVar2 | 0x40000000;
          return 0;
        }
        return 0;
      }
    }
  }
  *(undefined2 *)(param_1 + 0x24) = 0;
  return 2;
}

