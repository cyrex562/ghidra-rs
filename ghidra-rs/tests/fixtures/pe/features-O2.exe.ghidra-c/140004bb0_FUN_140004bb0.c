
void FUN_140004bb0(byte *param_1,byte param_2)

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
  return;
}

