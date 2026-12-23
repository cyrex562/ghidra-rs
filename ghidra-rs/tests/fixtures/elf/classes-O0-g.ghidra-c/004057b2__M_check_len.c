
/* DWARF original prototype: size_type _M_check_len(vector<int,_std::allocator<int>_> * this,
   size_type __n, char * __s) */

size_type __thiscall
std::vector<int,_std::allocator<int>_>::_M_check_len
          (vector<int,_std::allocator<int>_> *this,size_type __n,char *__s)

{
  size_type sVar1;
  size_type sVar2;
  ulong *puVar3;
  long in_FS_OFFSET;
  char *__s_local;
  size_type __n_local;
  vector<int,_std::allocator<int>_> *this_local;
  size_type local_30;
  size_type __len;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  __n_local = __n;
  this_local = this;
  sVar1 = max_size(this);
  sVar2 = size(this_local);
  if (sVar1 - sVar2 < __n_local) {
    if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
      __stack_chk_fail();
    }
    std::__throw_length_error(__s);
  }
  sVar1 = size(this_local);
  local_30 = size(this_local);
  puVar3 = max<long_unsigned_int>(&local_30,&__n_local);
  __len = *puVar3 + sVar1;
  sVar1 = size(this_local);
  if (sVar1 <= __len) {
    sVar1 = max_size(this_local);
    if (__len <= sVar1) {
      sVar1 = __len;
      goto LAB_0040589b;
    }
  }
  sVar1 = max_size(this_local);
LAB_0040589b:
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return sVar1;
}

