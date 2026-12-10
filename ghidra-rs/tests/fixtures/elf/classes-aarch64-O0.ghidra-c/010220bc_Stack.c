
/* Stack<long long>::Stack(int) */

void __thiscall Stack<long_long>::Stack(Stack<long_long> *this,int param_1)

{
  undefined1 auVar1 [16];
  void *pvVar2;
  size_t size;
  
  auVar1._8_8_ = 0;
  auVar1._0_8_ = (long)param_1;
  size = (long)param_1 * 8;
  if (SUB168(auVar1 * ZEXT816(8),8) != 0) {
    size = 0xffffffffffffffff;
  }
  pvVar2 = operator_new__(size);
  *(void **)this = pvVar2;
  *(int *)(this + 8) = param_1;
  *(undefined4 *)(this + 0xc) = 0;
  return;
}

