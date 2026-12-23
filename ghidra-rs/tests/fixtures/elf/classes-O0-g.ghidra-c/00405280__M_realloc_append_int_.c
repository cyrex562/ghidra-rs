
/* WARNING: Removing unreachable block (ram,0x0040543d) */
/* WARNING: Restarted to delay deadcode elimination for space: stack */
/* DWARF original prototype: void _M_realloc_append<int>(vector<int,_std::allocator<int>_> * this)
    */

void __thiscall
std::vector<int,_std::allocator<int>_>::_M_realloc_append<int>
          (vector<int,_std::allocator<int>_> *this)

{
  long lVar1;
  undefined4 *puVar2;
  _Tp_alloc_type *__alloc;
  pointer piVar3;
  undefined4 *in_RSI;
  long in_FS_OFFSET;
  vector<int,_std::allocator<int>_> *this_local;
  iterator local_d0;
  size_type __len;
  pointer __old_start;
  pointer __old_finish;
  size_type __elems;
  pointer __new_start;
  pointer __new_finish;
  vector<int,_std::allocator<int>_> *local_98;
  pointer local_90;
  pointer local_78;
  undefined4 *local_70;
  vector<int,_std::allocator<int>_> *local_68;
  undefined4 *local_60;
  pointer local_58;
  iterator *local_48;
  _Guard_alloc *local_40;
  _Guard_alloc __guard;
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  __len = _M_check_len(this,1,"vector::_M_realloc_append");
  __old_start = *(pointer *)&(this->super__Vector_base<int,_std::allocator<int>_>)._M_impl;
  __old_finish = *(pointer *)
                  &(this->super__Vector_base<int,_std::allocator<int>_>)._M_impl.field_0x8;
  __guard._M_storage = (pointer)begin(this);
  local_d0 = end(this);
  local_48 = &local_d0;
  local_40 = &__guard;
  __elems = (long)local_d0._M_current - (long)__guard._M_storage >> 2;
  __new_start = _Vector_base<int,_std::allocator<int>_>::_M_allocate
                          (&this->super__Vector_base<int,_std::allocator<int>_>,__len);
  __new_finish = __new_start;
  _Guard_alloc::_Guard_alloc
            (&__guard,__new_start,__len,&this->super__Vector_base<int,_std::allocator<int>_>);
  local_90 = __new_start + __elems;
  local_98 = this;
  local_78 = local_90;
  local_70 = in_RSI;
  local_68 = this;
  local_58 = local_90;
  puVar2 = operator_new(4,local_90);
  local_60 = local_70;
  *puVar2 = *local_70;
  __alloc = _Vector_base<int,_std::allocator<int>_>::_M_get_Tp_allocator
                      (&this->super__Vector_base<int,_std::allocator<int>_>);
  piVar3 = _S_relocate(__old_start,__old_finish,__new_start,__alloc);
  __new_finish = piVar3 + 1;
  __guard._M_storage = __old_start;
  __guard._M_len =
       *(long *)&(this->super__Vector_base<int,_std::allocator<int>_>)._M_impl.field_0x10 -
       (long)__old_start >> 2;
  _Guard_alloc::~_Guard_alloc(&__guard);
  *(pointer *)&(this->super__Vector_base<int,_std::allocator<int>_>)._M_impl = __new_start;
  *(pointer *)&(this->super__Vector_base<int,_std::allocator<int>_>)._M_impl.field_0x8 =
       __new_finish;
  *(pointer *)&(this->super__Vector_base<int,_std::allocator<int>_>)._M_impl.field_0x10 =
       __new_start + __len;
  if (lVar1 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

