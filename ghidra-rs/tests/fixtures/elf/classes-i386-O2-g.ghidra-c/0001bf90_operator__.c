
/* DWARF original prototype: void operator()(anon_class_12_3_81671f78 * this) */

void __thiscall
std::__1::vector<int,_std::__1::allocator<int>_>::emplace_back<int>::anon_class_12_3_81671f78::
operator()(anon_class_12_3_81671f78 *this)

{
  pointer piVar1;
  vector<int,_std::__1::allocator<int>_> *pvVar2;
  pointer __src;
  int *piVar3;
  uint uVar4;
  void *pvVar5;
  uint uVar6;
  uint uVar7;
  size_t __n;
  pointer __dest;
  size_t __size;
  
  pvVar2 = this->this;
                    /* Unresolved local var:
                       __split_buffer<int,_std::__1::allocator<int>,_std::__1::__split_buffer_pointer_layout>
                       __v@[???]
                       Unresolved local var: pointer __end@[???] */
  __src = pvVar2->__begin_;
  __n = (int)pvVar2->__end_ - (int)__src;
  uVar4 = ((int)__n >> 2) + 1;
                    /* Unresolved local var: size_type __ms@[???]
                       Unresolved local var: size_type __cap@[???] */
  if (0x3fffffff < uVar4) {
                    /* WARNING: Subroutine does not return */
    __throw_length_error();
  }
  uVar7 = (int)(pvVar2->field_2).__cap_ - (int)__src;
  uVar6 = (int)uVar7 >> 1;
  if ((uint)((int)uVar7 >> 1) <= uVar4) {
    uVar6 = uVar4;
  }
  uVar4 = 0x3fffffff;
  if (uVar7 < 0x7ffffffc) {
    uVar4 = uVar6;
  }
                    /* Unresolved local var: pointer __begin@[???]
                       Unresolved local var: __allocation_result<int_*,_unsigned_int>
                       __allocation@[???] */
  if (0x3fffffff < uVar4) {
                    /* WARNING: Subroutine does not return */
    __throw_bad_array_new_length();
  }
  piVar3 = this->__args;
                    /* Unresolved local var: size_t __size@[???] */
  pvVar5 = operator_new(uVar4 * 4);
  *(int *)((int)pvVar5 + __n) = *piVar3;
                    /* Unresolved local var: pointer __new_begin@[???] */
  __dest = (pointer)((int)pvVar5 + ((int)__n >> 2) * -4 + __n);
  piVar1 = (pointer)((int)pvVar5 + __n + 4);
  memcpy(__dest,__src,__n);
                    /* Unresolved local var: pointer __sb_begin@[DW_OP_reg7(EDI)]
                       Unresolved local var: pointer __vector_begin@[DW_OP_reg0(EAX)]
                       Unresolved local var: pointer __vector_sentinel@[DW_OP_reg0(EAX)]
                       Unresolved local var: pointer __sb_sentinel@[DW_OP_reg6(ESI)]
                       Unresolved local var: pointer __sb_cap@[???] */
  pvVar2->__begin_ = __dest;
  pvVar2->__end_ = piVar1;
  (pvVar2->field_2).__cap_ = (pointer)((int)pvVar5 + uVar4 * 4);
  if (__src != (pointer)0x0) {
    operator_delete(__src,uVar7);
  }
  *this->__end = piVar1;
  return;
}

