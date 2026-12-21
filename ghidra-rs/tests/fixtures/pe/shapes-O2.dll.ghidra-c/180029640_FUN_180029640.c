
/* WARNING: Removing unreachable block (ram,0x0001800296cd) */

char * FUN_180029640(int param_1)

{
  uint *puVar1;
  dword *pdVar2;
  uint *puVar3;
  longlong lVar4;
  
  lVar4 = 0;
  while ((0x33818 < *(uint *)(IMAGE_SECTION_HEADER_180000180.Name + lVar4 + 0xc) ||
         (*(uint *)(IMAGE_SECTION_HEADER_180000180.Name + lVar4 + 0xc) +
          *(int *)(IMAGE_SECTION_HEADER_180000180.Name + lVar4 + 8) < 0x33819))) {
    lVar4 = lVar4 + 0x28;
    if ((int)lVar4 == 0x118) {
      return (char *)0x0;
    }
  }
  pdVar2 = &DWORD_180033824;
  do {
    puVar3 = pdVar2;
    if (*pdVar2 == 0) {
      return (char *)0x0;
    }
    do {
      if (param_1 < 1) {
        return IMAGE_DOS_HEADER_180000000.e_magic + *puVar3;
      }
      param_1 = param_1 + -1;
      pdVar2 = puVar3 + 5;
      puVar1 = puVar3 + 3;
      puVar3 = pdVar2;
    } while (*puVar1 != 0);
  } while( true );
}

