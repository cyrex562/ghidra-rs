
int FUN_0042bdfc(int param_1)

{
  Misc *pMVar1;
  dword dVar2;
  dword *pdVar3;
  int iVar4;
  bool bVar5;
  
  iVar4 = 7;
  pMVar1 = &IMAGE_SECTION_HEADER_00400170.Misc;
  while ((0x33a80 < pMVar1[1].PhysicalAddress ||
         (pMVar1[1].PhysicalAddress + pMVar1->PhysicalAddress < 0x33a81))) {
    pMVar1 = pMVar1 + 10;
    iVar4 = iVar4 + -1;
    if (iVar4 == 0) {
      return 0;
    }
  }
  pdVar3 = &DWORD_00433a8c;
  while( true ) {
    dVar2 = pdVar3[-2];
    bVar5 = dVar2 == 0;
    if (bVar5) {
      dVar2 = *pdVar3;
    }
    if (bVar5 && dVar2 == 0) break;
    if (param_1 < 1) {
      return *pdVar3 + 0x400000;
    }
    pdVar3 = pdVar3 + 5;
    param_1 = param_1 + -1;
  }
  return 0;
}

