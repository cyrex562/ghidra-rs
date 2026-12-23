
bool FUN_14007cf20(longlong *param_1,byte *param_2,byte *param_3,ulonglong param_4,int param_5)

{
  longlong lVar1;
  char cVar2;
  undefined7 extraout_var;
  undefined7 extraout_var_00;
  undefined7 extraout_var_01;
  undefined7 extraout_var_02;
  undefined7 extraout_var_03;
  bool bVar3;
  
  cVar2 = FUN_14007c680(param_1,param_2,param_3,param_4);
  if ((int)CONCAT71(extraout_var,cVar2) != 0) {
    do {
      bVar3 = false;
      switch(*param_2) {
      case 0x13:
      case 0x71:
        param_5 = 1;
        break;
      default:
        goto switchD_14007cf9b_caseD_14;
      case 0x30:
        if (param_5 != 0) {
          return false;
        }
        lVar1 = *(longlong *)(param_2 + 0x20);
        bVar3 = FUN_14007cf20(param_1,*(byte **)(lVar1 + 8),param_3,param_4 & 0xffffffff,1);
        if ((int)CONCAT71(extraout_var_02,bVar3) != 0) {
          return true;
        }
        bVar3 = FUN_14007cf20(param_1,*(byte **)(lVar1 + 0x28),param_3,param_4 & 0xffffffff,1);
        param_5 = 1;
        if ((int)CONCAT71(extraout_var_03,bVar3) != 0) {
          return true;
        }
        break;
      case 0x31:
        bVar3 = param_5 != 0;
        param_5 = 1;
        if ((bVar3) && ((param_2[5] & 8) != 0)) {
          return false;
        }
        break;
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
        bVar3 = FUN_14007cf20(param_1,*(byte **)(param_2 + 0x18),param_3,param_4 & 0xffffffff,
                              param_5);
        if ((int)CONCAT71(extraout_var_01,bVar3) != 0) {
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
        param_5 = 1;
        if (param_2[2] != 0x2d) {
          return false;
        }
      }
      param_2 = *(byte **)(param_2 + 0x10);
      cVar2 = FUN_14007c680(param_1,param_2,param_3,param_4 & 0xffffffff);
    } while ((int)CONCAT71(extraout_var_00,cVar2) != 0);
  }
  bVar3 = *param_3 != 0x78;
switchD_14007cf9b_caseD_14:
  return bVar3;
}

