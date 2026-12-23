
uchar __cdecl __atomic_fetch_umin_1(uchar *param_1,uchar param_2,int param_3)

{
  byte bVar1;
  byte bVar2;
  byte bVar3;
  bool bVar4;
  
  bVar2 = *param_1;
  do {
    bVar3 = param_2;
    if (bVar2 <= param_2) {
      bVar3 = bVar2;
    }
    LOCK();
    bVar1 = *param_1;
    bVar4 = bVar2 == bVar1;
    if (bVar4) {
      *param_1 = bVar3;
    }
    else {
      bVar2 = bVar1;
    }
    UNLOCK();
  } while (!bVar4);
  return bVar2;
}

