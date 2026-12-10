
/* std::string::__is_long[abi:nie220108]() const */

bool __thiscall std::string::__is_long_abi_nie220108_(string *this)

{
  return ((byte)*this & 1) != 0;
}

