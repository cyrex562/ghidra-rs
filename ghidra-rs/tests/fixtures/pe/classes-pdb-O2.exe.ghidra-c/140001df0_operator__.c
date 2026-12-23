
void __thiscall
std::__1::vector<int,std::__1::allocator<int>_>::emplace_back<int>::<lambda2>::operator()
          (<lambda2> *this)

{
  vector<int,std::__1::allocator<int>_> *pvVar1;
  int *piVar2;
  ulonglong uVar3;
  void *pvVar4;
  int *piVar5;
  longlong lVar6;
  ulonglong uVar7;
  ulong64 uVar8;
  ulonglong uVar9;
  int *piVar10;
  
  pvVar1 = this->__this;
  lVar6 = (longlong)pvVar1->__end_ - (longlong)pvVar1->__begin_;
  uVar3 = (lVar6 >> 2) + 1;
  if (uVar3 >> 0x3e != 0) {
                    /* WARNING: Subroutine does not return */
    __throw_length_error();
  }
  uVar7 = (longlong)(pvVar1->field2_0x10).__cap_ - (longlong)pvVar1->__begin_;
  uVar9 = (longlong)uVar7 >> 1;
  if (uVar9 <= uVar3) {
    uVar9 = uVar3;
  }
  if (0x7ffffffffffffffb < uVar7) {
    uVar9 = 0x3fffffffffffffff;
  }
  if (0x3fffffffffffffff < uVar9) {
                    /* WARNING: Subroutine does not return */
    __throw_bad_array_new_length();
  }
  piVar2 = this->__args;
  pvVar4 = operator_new(uVar9 * 4);
  *(int *)((longlong)pvVar4 + lVar6) = *piVar2;
  piVar10 = (int *)((longlong)pvVar4 + lVar6 + 4);
  piVar2 = pvVar1->__begin_;
  uVar8 = (longlong)pvVar1->__end_ - (longlong)piVar2;
  piVar5 = (int *)((longlong)pvVar4 + (lVar6 - uVar8));
  memcpyFast((uchar *)piVar5,(uchar *)piVar2,uVar8);
  pvVar1->__begin_ = piVar5;
  pvVar1->__end_ = piVar10;
  (pvVar1->field2_0x10).__cap_ = (int *)((longlong)pvVar4 + uVar9 * 4);
  if (piVar2 != (int *)0x0) {
    operator_delete(piVar2);
  }
  *this->__end = piVar10;
  return;
}

