
/* WARNING: Heritage AFTER dead removal. Example location: x0 : 0x010239b0 */
/* WARNING: Restarted to delay deadcode elimination for space: register */
/* std::allocator<int>::allocate[abi:nie220108](unsigned long) */

void __thiscall std::allocator<int>::allocate_abi_nie220108_(allocator<int> *this,ulong param_1)

{
  ulong uVar1;
  
  uVar1 = _ZNSt3__116allocator_traitsINS_9allocatorIiEEE8max_sizeB9nie220108IS2_TnNS_9enable_ifIX16__has_max_size_vIKT_EEiE4typeELi0EEEmRKS2_
                    (this);
  if (uVar1 <= param_1 && param_1 - uVar1 != 0) {
                    /* WARNING: Subroutine does not return */
    __throw_bad_array_new_length_abi_nie220108_();
  }
  __libcpp_allocate_abi_nie220108_<int>(param_1 - uVar1,uVar1,4);
  return;
}

