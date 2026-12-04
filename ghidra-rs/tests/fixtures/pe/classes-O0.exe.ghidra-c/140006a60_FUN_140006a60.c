
ulonglong FUN_140006a60(longlong *param_1,longlong *param_2,undefined8 *param_3)

{
  uint uVar1;
  char *pcVar2;
  int iVar3;
  undefined *puVar4;
  longlong lVar5;
  char *_Str1;
  ulonglong unaff_RDI;
  undefined7 uVar6;
  
  pcVar2 = (char *)param_2[1];
  if ((pcVar2 == "Dn") || (((*pcVar2 == 'D' && (pcVar2[1] == 'n')) && (pcVar2[2] == '\0')))) {
    if (((longlong *)param_1[3] == (longlong *)0x0) ||
       (lVar5 = FUN_140005f70((longlong *)param_1[3],&PTR_PTR_140058be8,
                              (longlong *)&PTR_PTR_140058d08,0), lVar5 == 0)) {
      puVar4 = &DAT_140058da0;
    }
    else {
      puVar4 = &DAT_140058d90;
    }
    *param_3 = puVar4;
LAB_140006b07:
    unaff_RDI = CONCAT71((int7)(unaff_RDI >> 8),1);
  }
  else {
    uVar1 = *(uint *)(param_1 + 2);
    uVar6 = (undefined7)(unaff_RDI >> 8);
    if ((uVar1 & 0x18) == 0) {
      lVar5 = FUN_140005f70(param_2,&PTR_PTR_140058be8,(longlong *)&PTR_PTR_140058c88,0);
      if (lVar5 != 0) {
        if ((*(byte *)(lVar5 + 0x10) & 0x18) != 0) goto LAB_140006a9f;
        _Str1 = (char *)param_1[1];
        unaff_RDI = CONCAT71(uVar6,1);
        if (_Str1 == pcVar2) goto LAB_140006b88;
        goto LAB_140006ab2;
      }
    }
    else {
LAB_140006a9f:
      unaff_RDI = CONCAT71(uVar6,1);
      if (param_1 == param_2) goto LAB_140006b88;
      _Str1 = (char *)param_1[1];
LAB_140006ab2:
      unaff_RDI = CONCAT71(uVar6,1);
      iVar3 = strcmp(_Str1,pcVar2);
      if (iVar3 == 0) goto LAB_140006b88;
    }
    unaff_RDI = 0;
    lVar5 = FUN_140005f70(param_2,&PTR_PTR_140058be8,(longlong *)&PTR_PTR_140058d48,0);
    if (lVar5 == 0) goto LAB_140006b88;
    if (((~uVar1 & *(uint *)(lVar5 + 0x10) & 7) == 0) &&
       ((uVar1 & ~*(uint *)(lVar5 + 0x10) & 0x60) == 0)) {
      pcVar2 = *(char **)(*(longlong *)(lVar5 + 0x18) + 8);
      if ((*(char **)(param_1[3] + 8) == pcVar2) ||
         (iVar3 = strcmp(*(char **)(param_1[3] + 8),pcVar2), iVar3 == 0)) {
        pcVar2 = *(char **)(*(longlong *)(lVar5 + 0x20) + 8);
        if (*(char **)(param_1[4] + 8) != pcVar2) {
          iVar3 = strcmp(*(char **)(param_1[4] + 8),pcVar2);
          unaff_RDI = (ulonglong)(iVar3 == 0);
          goto LAB_140006b88;
        }
        goto LAB_140006b07;
      }
    }
    unaff_RDI = 0;
  }
LAB_140006b88:
  return unaff_RDI & 0xffffffff;
}

