
/* std::vector<int, std::allocator<int>
   >::emplace_back<int>(int&&)::{lambda()#2}::TEMPNAMEPLACEHOLDERVALUE() const */

void __thiscall
std::vector<int,std::allocator<int>>::emplace_back<int>(int&&)::{lambda()#2}::operator()
          (_lambda___2_ *this)

{
  int *piVar1;
  
  piVar1 = __emplace_back_slow_path<int>
                     (*(vector<int,std::allocator<int>> **)(this + 0x10),*(int **)(this + 8));
  **(undefined8 **)this = piVar1;
  return;
}

