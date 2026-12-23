
/* DWARF original prototype: void operator()(anon_class_24_3_f9b851c5 * this) */

void __thiscall
std::__1::vector<int,_std::__1::allocator<int>_>::emplace_back<int>::anon_class_24_3_f9b851c5::
operator()(anon_class_24_3_f9b851c5 *this)

{
  ulong uVar1;
  int *piVar2;
  pointer __src;
  void *pvVar3;
  ulong uVar4;
  ulong uVar5;
  size_t __n;
  vector<int,_std::__1::allocator<int>_> *pvVar6;
  int *piVar7;
  
  pvVar6 = this->this;
                    /* Unresolved local var:
                       __split_buffer<int,_std::__1::allocator<int>,_std::__1::__split_buffer_pointer_layout>
                       __v@[???]
                       Unresolved local var: pointer __end@[???] */
  __src = pvVar6->__begin_;
  __n = (long)pvVar6->__end_ - (long)__src;
  uVar1 = ((long)__n >> 2) + 1;
                    /* Unresolved local var: size_type __ms@[???]
                       Unresolved local var: size_type __cap@[???] */
  if (uVar1 >> 0x3e != 0) {
                    /* WARNING: Subroutine does not return */
    __throw_length_error();
  }
  uVar5 = (long)(pvVar6->field_2).__cap_ - (long)__src;
  uVar4 = (long)uVar5 >> 1;
  if (uVar4 <= uVar1) {
    uVar4 = uVar1;
  }
  if (0x7ffffffffffffffb < uVar5) {
    uVar4 = 0x3fffffffffffffff;
  }
                    /* Unresolved local var: pointer __begin@[???] */
  if (uVar4 >> 0x3e != 0) {
                    /* WARNING: Subroutine does not return */
    __throw_bad_array_new_length();
  }
                    /* Unresolved local var: size_t __size@[???] */
  piVar7 = this->__args;
  pvVar3 = operator_new(uVar4 * 4);
  piVar2 = (int *)((long)pvVar3 + __n);
                    /* Unresolved local var: pointer __new_begin@[???] */
  *piVar2 = *piVar7;
  memcpy(piVar2 + -((long)__n >> 2),__src,__n);
                    /* Unresolved local var: pointer __vector_begin@[DW_OP_reg20(x20)]
                       Unresolved local var: pointer __vector_sentinel@[DW_OP_reg20(x20)]
                       Unresolved local var: pointer __sb_cap@[DW_OP_reg23(x23)]
                       Unresolved local var: pointer __sb_begin@[DW_OP_reg24(x24)]
                       Unresolved local var: pointer __sb_sentinel@[DW_OP_reg26(x26)] */
  pvVar6->__begin_ = piVar2 + -((long)__n >> 2);
  pvVar6->__end_ = piVar2 + 1;
  (pvVar6->field_2).__cap_ = (pointer)((long)pvVar3 + uVar4 * 4);
  if (__src != (pointer)0x0) {
                    /* Unresolved local var: size_t __size@[DW_OP_reg21(x21)] */
    free(__src);
  }
  *this->__end = piVar2 + 1;
  return;
}

