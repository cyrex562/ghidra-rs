
undefined8 FUN_14003db40(longlong *param_1)

{
  char *pcVar1;
  undefined8 in_RAX;
  undefined8 uVar2;
  char *pcVar3;
  char *pcVar4;
  char *pcVar5;
  
  pcVar5 = (char *)*param_1;
  pcVar1 = (char *)param_1[1];
  uVar2 = CONCAT71((int7)((ulonglong)in_RAX >> 8),1);
  if (pcVar5 == pcVar1) {
    return uVar2;
  }
  if (*pcVar5 == 'h') {
    pcVar4 = pcVar5 + 1;
    *param_1 = (longlong)pcVar4;
    pcVar3 = pcVar4;
    if ((pcVar4 != pcVar1) && (*pcVar4 == 'n')) {
      pcVar3 = pcVar5 + 2;
      *param_1 = (longlong)pcVar3;
    }
    if (pcVar1 == pcVar3) {
      return uVar2;
    }
    if (9 < (int)*pcVar3 - 0x30U) {
      return uVar2;
    }
    do {
      if (9 < (int)*pcVar3 - 0x30U) {
        pcVar5 = pcVar3;
        goto LAB_14003dc32;
      }
      pcVar3 = pcVar3 + 1;
      *param_1 = (longlong)pcVar3;
    } while (pcVar3 != pcVar1);
    pcVar5 = pcVar1;
LAB_14003dc32:
    if (pcVar5 == pcVar4) {
      return uVar2;
    }
  }
  else {
    if (*pcVar5 != 'v') {
      return uVar2;
    }
    pcVar3 = pcVar5 + 1;
    *param_1 = (longlong)pcVar3;
    pcVar4 = pcVar3;
    if ((pcVar3 != pcVar1) && (*pcVar3 == 'n')) {
      pcVar4 = pcVar5 + 2;
      *param_1 = (longlong)pcVar4;
    }
    if (pcVar1 == pcVar4) {
      return uVar2;
    }
    if (9 < (int)*pcVar4 - 0x30U) {
      return uVar2;
    }
    do {
      if (9 < (int)*pcVar4 - 0x30U) {
        pcVar5 = pcVar4;
        goto LAB_14003dc58;
      }
      pcVar4 = pcVar4 + 1;
      *param_1 = (longlong)pcVar4;
    } while (pcVar4 != pcVar1);
    pcVar5 = pcVar1;
LAB_14003dc58:
    if (pcVar5 == pcVar3) {
      return uVar2;
    }
    if (pcVar4 == pcVar1) {
      return uVar2;
    }
    if (*pcVar4 != '_') {
      return uVar2;
    }
    pcVar5 = pcVar4 + 1;
    *param_1 = (longlong)pcVar5;
    pcVar3 = pcVar5;
    if ((pcVar5 != pcVar1) && (*pcVar5 == 'n')) {
      pcVar3 = pcVar4 + 2;
      *param_1 = (longlong)pcVar3;
    }
    if (pcVar1 == pcVar3) {
      return uVar2;
    }
    if (9 < (int)*pcVar3 - 0x30U) {
      return uVar2;
    }
    do {
      if (9 < (int)*pcVar3 - 0x30U) {
        pcVar4 = pcVar3;
        goto LAB_14003dcbf;
      }
      pcVar3 = pcVar3 + 1;
      *param_1 = (longlong)pcVar3;
    } while (pcVar3 != pcVar1);
    pcVar4 = pcVar1;
LAB_14003dcbf:
    if (pcVar4 == pcVar5) {
      return uVar2;
    }
  }
  if ((pcVar3 == pcVar1) || (*pcVar3 != '_')) {
    return uVar2;
  }
  *param_1 = (longlong)(pcVar3 + 1);
  return 0;
}

