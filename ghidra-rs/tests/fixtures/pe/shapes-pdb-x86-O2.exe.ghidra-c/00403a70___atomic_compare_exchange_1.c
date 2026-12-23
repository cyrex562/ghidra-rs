
int __cdecl
__atomic_compare_exchange_1(uchar *param_1,uchar *param_2,uchar param_3,int param_4,int param_5)

{
  uchar uVar1;
  bool bVar2;
  
  uVar1 = *param_2;
  LOCK();
  bVar2 = uVar1 == *param_1;
  if (bVar2) {
    *param_1 = param_3;
  }
  else {
    uVar1 = *param_1;
  }
  UNLOCK();
  if (!bVar2) {
    *param_2 = uVar1;
  }
  return (uint)bVar2;
}

