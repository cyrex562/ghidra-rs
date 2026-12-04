
/* Stack<long long>::Stack(int) */

void __thiscall Stack<long_long>::Stack(Stack<long_long> *this,int param_1)

{
  ulong uVar1;
  void *pvVar2;
  
  if ((ulong)(long)param_1 < 0x1000000000000000) {
    uVar1 = (long)param_1 << 3;
  }
  else {
    uVar1 = __cxa_throw_bad_array_new_length();
  }
  pvVar2 = operator_new__(uVar1);
  *(void **)this = pvVar2;
  *(int *)(this + 8) = param_1;
  *(undefined4 *)(this + 0xc) = 0;
  return;
}

