
uint __cdecl __atomic_fetch_nand_4(uint *param_1,uint param_2,int param_3)

{
  uint uVar1;
  uint uVar2;
  bool bVar3;
  
  uVar2 = *param_1;
  do {
    LOCK();
    uVar1 = *param_1;
    bVar3 = uVar2 == uVar1;
    if (bVar3) {
      *param_1 = ~(uVar2 & param_2);
    }
    else {
      uVar2 = uVar1;
    }
    UNLOCK();
  } while (!bVar3);
  return uVar2;
}

