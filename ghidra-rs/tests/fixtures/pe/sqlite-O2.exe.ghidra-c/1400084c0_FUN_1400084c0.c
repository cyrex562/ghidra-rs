
undefined8 FUN_1400084c0(undefined8 param_1,char *param_2)

{
  int iVar1;
  longlong lVar2;
  
  lVar2 = 8;
  do {
    iVar1 = strcmp(param_2,*(char **)(&UNK_14011bff8 + lVar2));
    if (iVar1 == 0) {
      return *(undefined8 *)((longlong)&PTR_s_AreFileApisANSI_14011c000 + lVar2);
    }
    lVar2 = lVar2 + 0x18;
  } while (lVar2 != 0x788);
  return 0;
}

