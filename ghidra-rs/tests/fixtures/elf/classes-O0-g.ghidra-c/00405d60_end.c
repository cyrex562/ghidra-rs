
/* DWARF original prototype: const_iterator end(vector<int,_std::allocator<int>_> * this) */

const_iterator __thiscall
std::vector<int,_std::allocator<int>_>::end(vector<int,_std::allocator<int>_> *this)

{
  long in_FS_OFFSET;
  vector<int,_std::allocator<int>_> *this_local;
  
  if (*(long *)(in_FS_OFFSET + 0x28) != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return (const_iterator)
         *(int **)&(this->super__Vector_base<int,_std::allocator<int>_>)._M_impl.field_0x8;
}

