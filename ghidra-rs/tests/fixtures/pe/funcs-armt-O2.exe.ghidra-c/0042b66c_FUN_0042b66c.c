
char * FUN_0042b66c(int param_1)

{
  Misc *pMVar1;
  dword dVar2;
  dword *pdVar3;
  int iVar4;
  bool bVar5;
  
  iVar4 = 7;
  pMVar1 = &IMAGE_SECTION_HEADER_00400170.Misc;
  while ((0x329f8 < pMVar1[1].PhysicalAddress ||
         (pMVar1[1].PhysicalAddress + pMVar1->PhysicalAddress < 0x329f9))) {
    pMVar1 = pMVar1 + 10;
    iVar4 = iVar4 + -1;
    if (iVar4 == 0) {
      return (char *)0x0;
    }
  }
  pdVar3 = &DWORD_00432a04;
  while( true ) {
    dVar2 = pdVar3[-2];
    bVar5 = dVar2 == 0;
    if (bVar5) {
      dVar2 = *pdVar3;
    }
    if (bVar5 && dVar2 == 0) break;
    if (param_1 < 1) {
      return IMAGE_DOS_HEADER_00400000.e_magic + *pdVar3;
    }
    pdVar3 = pdVar3 + 5;
    param_1 = param_1 + -1;
  }
  return (char *)0x0;
}

