
undefined8 FUN_14007bef0(longlong param_1,char *param_2)

{
  byte bVar1;
  ushort uVar2;
  uint uVar3;
  longlong lVar4;
  
  uVar2 = *(ushort *)(param_1 + 0x24);
  if ((uVar2 != 2) || ((param_2[4] & 1U) == 0)) {
    switch(*param_2) {
    case -0x74:
    case -0x51:
    case -0x4e:
      break;
    case -0x73:
    case -0x72:
    case -0x71:
    case -0x70:
    case -0x6f:
    case -0x6e:
    case -0x6d:
    case -0x6c:
    case -0x6b:
    case -0x6a:
    case -0x69:
    case -0x68:
    case -0x67:
    case -0x66:
    case -100:
    case -99:
    case -0x62:
    case -0x61:
    case -0x60:
    case -0x5f:
    case -0x5e:
    case -0x5d:
    case -0x5c:
    case -0x5b:
    case -0x57:
    case -0x56:
    case -0x54:
    case -0x53:
    case -0x52:
    case -0x50:
    case -0x4f:
      return 0;
    case -0x65:
      if (uVar2 != 4) {
        if (uVar2 == 5) {
          *param_2 = 'x';
          return 0;
        }
        return 0;
      }
      break;
    case -0x55:
      uVar3 = *(uint *)(param_2 + 4);
      if ((3 < uVar2 || (uVar3 & 0x80000) != 0) && ((uVar3 & 0x1000000) == 0)) {
        if (uVar2 == 5) {
          *(uint *)(param_2 + 4) = uVar3 | 0x40000000;
          return 0;
        }
        return 0;
      }
      break;
    default:
      if (*param_2 != ';') {
        return 0;
      }
      if ((*(uint *)(param_2 + 4) & 0x4000400) == 0) {
        lVar4 = 0;
        do {
          bVar1 = *(byte *)(*(longlong *)(param_2 + 8) + lVar4);
          if (bVar1 == (&DAT_14010498c)[lVar4]) {
            if ((ulonglong)bVar1 == 0) goto code_r0x00014007bfb3;
          }
          else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[(byte)(&DAT_14010498c)[lVar4]]) {
            lVar4 = 0;
            goto LAB_14007c037;
          }
          lVar4 = lVar4 + 1;
        } while( true );
      }
    case -0x5a:
    case -0x59:
    case -0x58:
switchD_14007bf2f_caseD_a6:
      if ((param_2[4] & 8U) == 0) {
        if ((uVar2 == 3) && (*(int *)(param_2 + 0x2c) == *(int *)(param_1 + 0x28))) {
          return 0;
        }
      }
      else if (uVar2 != 2) {
        return 0;
      }
    }
  }
  *(undefined2 *)(param_1 + 0x24) = 0;
  return 2;
LAB_14007c037:
  bVar1 = *(byte *)(*(longlong *)(param_2 + 8) + lVar4);
  if (bVar1 == "false"[lVar4]) {
    if ((ulonglong)bVar1 == 0) goto code_r0x00014007c04b;
  }
  else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[(byte)"false"[lVar4]])
  goto switchD_14007bf2f_caseD_a6;
  lVar4 = lVar4 + 1;
  goto LAB_14007c037;
code_r0x00014007c04b:
  uVar3 = 0x20000000;
  goto LAB_14007c050;
code_r0x00014007bfb3:
  uVar3 = 0x10000000;
LAB_14007c050:
  *param_2 = -0x57;
  *(uint *)(param_2 + 4) = uVar3 | *(uint *)(param_2 + 4);
  return 1;
}

