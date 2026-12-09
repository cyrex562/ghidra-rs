
/* Library Function - Single Match
    public: virtual __thiscall std::exception::~exception(void)
   
   Libraries: Visual Studio 2015, Visual Studio 2017, Visual Studio 2019 */

void __thiscall std::exception::~exception(exception *this)

{
  *(undefined ***)this = vftable;
  __std_exception_destroy(this + 4);
  return;
}

