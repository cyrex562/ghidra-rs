
IMAGE_SECTION_HEADER * FUN_0042b462(char *param_1)

{
  uint uVar1;
  int iVar2;
  IMAGE_SECTION_HEADER *_Str1;
  int iVar3;
  
  uVar1 = FUN_00401bc8((int)param_1);
  if (uVar1 < 9) {
    iVar3 = 7;
    _Str1 = &IMAGE_SECTION_HEADER_00400170;
    do {
      iVar2 = strncmp(_Str1->Name,param_1,8);
      if (iVar2 == 0) {
        return _Str1;
      }
      _Str1 = _Str1 + 1;
      iVar3 = iVar3 + -1;
    } while (iVar3 != 0);
  }
  return (IMAGE_SECTION_HEADER *)0x0;
}

