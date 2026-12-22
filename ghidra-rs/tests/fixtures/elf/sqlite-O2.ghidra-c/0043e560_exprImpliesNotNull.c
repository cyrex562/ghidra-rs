
bool exprImpliesNotNull(undefined8 param_1,byte *param_2,byte *param_3,undefined4 param_4,
                       int param_5)

{
  byte bVar1;
  long lVar2;
  int iVar3;
  
joined_r0x0043e587:
  if ((param_2 == (byte *)0x0) || (param_3 == (byte *)0x0)) {
    if (param_2 == param_3) goto LAB_0043e659;
  }
  else {
    iVar3 = sqlite3ExprCompare_part_0(param_1,param_2,param_3,param_4);
    if (iVar3 == 0) {
LAB_0043e659:
      return *param_3 != 0x78;
    }
  }
  bVar1 = *param_2;
  if (0x71 < bVar1) {
    if (bVar1 != 0xae) {
      if (bVar1 < 0xaf) {
        if (1 < (byte)(bVar1 + 0x54)) {
          return false;
        }
      }
      else if (bVar1 != 0xb4) {
        return false;
      }
      goto switchD_0043e5d3_caseD_70;
    }
    if (param_5 != 0) {
      return false;
    }
    if (param_2[2] != 0x2d) {
      return false;
    }
    goto switchD_0043e5d3_caseD_13;
  }
  if (bVar1 < 0x13) {
    return false;
  }
  switch(bVar1) {
  case 0x13:
  case 0x71:
    break;
  default:
    goto LAB_0043e602;
  case 0x30:
    if (param_5 != 0) {
      return false;
    }
    lVar2 = *(long *)(param_2 + 0x20);
    iVar3 = exprImpliesNotNull(param_1,*(undefined8 *)(lVar2 + 8),param_3,param_4,1);
    if (iVar3 != 0) {
      return true;
    }
    iVar3 = exprImpliesNotNull(param_1,*(undefined8 *)(lVar2 + 0x20),param_3,param_4,1);
    if (iVar3 != 0) {
      return true;
    }
    break;
  case 0x31:
    if (param_5 != 0) {
      if ((param_2[5] & 8) != 0) {
        return false;
      }
      param_2 = *(byte **)(param_2 + 0x10);
      param_5 = 1;
      goto joined_r0x0043e587;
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
    iVar3 = exprImpliesNotNull(param_1,*(undefined8 *)(param_2 + 0x18),param_3,param_4,param_5);
    if (iVar3 != 0) {
      return true;
    }
switchD_0043e5d3_caseD_70:
    param_2 = *(byte **)(param_2 + 0x10);
    goto joined_r0x0043e587;
  case 0x70:
    goto switchD_0043e5d3_caseD_70;
  }
switchD_0043e5d3_caseD_13:
  param_2 = *(byte **)(param_2 + 0x10);
  param_5 = 1;
  goto joined_r0x0043e587;
LAB_0043e602:
  return false;
}

