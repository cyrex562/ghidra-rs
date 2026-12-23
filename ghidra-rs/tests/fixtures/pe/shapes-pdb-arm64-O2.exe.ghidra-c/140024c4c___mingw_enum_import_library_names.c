
char * __mingw_enum_import_library_names(int param_1)

{
  dword *pdVar1;
  dword *pdVar2;
  dword *pdVar3;
  int iVar4;
  uint *puVar5;
  
  iVar4 = 7;
  puVar5 = &IMAGE_SECTION_HEADER_140000180.VirtualAddress;
  while ((0x2c3e0 < *puVar5 || (puVar5[-1] + *puVar5 < 0x2c3e1))) {
    iVar4 = iVar4 + -1;
    puVar5 = puVar5 + 10;
    if (iVar4 == 0) {
      return (char *)0x0;
    }
  }
  pdVar2 = &DWORD_14002c3ec;
  do {
    pdVar3 = pdVar2;
    if (*pdVar2 == 0) {
      return (char *)0x0;
    }
    do {
      if (param_1 < 1) {
        return IMAGE_DOS_HEADER_140000000.e_magic + *pdVar3;
      }
      param_1 = param_1 + -1;
      pdVar2 = pdVar3 + 5;
      pdVar1 = pdVar3 + 3;
      pdVar3 = pdVar2;
    } while (*pdVar1 != 0);
  } while( true );
}

