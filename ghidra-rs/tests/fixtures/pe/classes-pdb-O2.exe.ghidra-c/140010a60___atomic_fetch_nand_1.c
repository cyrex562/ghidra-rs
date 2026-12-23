
uchar __cdecl __atomic_fetch_nand_1(uchar *param_1,uchar param_2,int param_3)

{
  byte bVar1;
  byte bVar2;
  bool bVar3;
  
  bVar2 = *param_1;
  do {
    LOCK();
    bVar1 = *param_1;
    bVar3 = bVar2 == bVar1;
    if (bVar3) {
      *param_1 = ~(bVar2 & param_2);
    }
    else {
      bVar2 = bVar1;
    }
    UNLOCK();
  } while (!bVar3);
  return bVar2;
}

