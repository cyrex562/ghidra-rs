
undefined4 FUN_14000f850(longlong param_1,char *param_2)

{
  undefined4 *puVar1;
  int iVar2;
  longlong lVar3;
  uint uVar4;
  int iVar5;
  int iVar6;
  char *_Str1;
  
  if (((param_2 != (char *)0x0) && (uVar4 = FUN_1400d1d60((longlong)param_2), param_1 != 0)) &&
     (lVar3 = *(longlong *)(param_1 + 0xb8), lVar3 != 0)) {
    iVar2 = *(int *)(lVar3 + 4);
    iVar6 = 2;
    do {
      puVar1 = (undefined4 *)(lVar3 + (longlong)iVar6 * 4);
      _Str1 = (char *)(lVar3 + (longlong)iVar6 * 4 + 8);
      iVar5 = strncmp(_Str1,param_2,(ulonglong)(uVar4 & 0x3fffffff));
      if ((iVar5 == 0) && (_Str1[uVar4 & 0x3fffffff] == '\0')) {
        return *puVar1;
      }
      iVar6 = iVar6 + puVar1[1];
    } while (iVar6 < iVar2);
  }
  return 0;
}

