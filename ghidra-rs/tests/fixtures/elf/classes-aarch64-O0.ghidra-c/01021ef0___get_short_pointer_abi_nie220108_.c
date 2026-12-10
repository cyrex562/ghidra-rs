
/* std::string::__get_short_pointer[abi:nie220108]() const */

void __thiscall std::string::__get_short_pointer_abi_nie220108_(string *this)

{
  pointer_traits<char_const*>::pointer_to_abi_nie220108_((char *)(this + 1));
  return;
}

