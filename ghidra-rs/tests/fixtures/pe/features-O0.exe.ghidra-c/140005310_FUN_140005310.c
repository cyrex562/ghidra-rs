
void FUN_140005310(byte *param_1,byte param_2)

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
  return;
}

