
undefined4 * __thiscall FUN_00401000(void *this,void *param_1,void *param_2)

{
  void *_Src;
  void *_Dst;
  uint _Size;
  
  _Src = param_1;
  *(undefined4 *)this = 0;
  *(undefined4 *)((int)this + 4) = 0;
  *(undefined4 *)((int)this + 8) = 0;
  *(undefined4 *)((int)this + 0xc) = 0;
  *(undefined4 *)((int)this + 0x10) = 0;
  *(undefined4 *)((int)this + 0x14) = 0;
  if (param_1 == param_2) {
    *(undefined4 *)((int)this + 0x14) = 0xf;
    *(undefined1 *)this = 0;
    return this;
  }
  _Size = (int)param_2 - (int)param_1;
  if (0x7fffffff < _Size) {
                    /* WARNING: Subroutine does not return */
    FUN_004017b0();
  }
  if (_Size < 0x10) {
    *(uint *)((int)this + 0x10) = _Size;
    *(undefined4 *)((int)this + 0x14) = 0xf;
    memcpy(this,param_1,_Size);
    *(undefined1 *)((int)this + _Size) = 0;
    return this;
  }
  param_1 = (void *)(_Size | 0xf);
  if (param_1 < (void *)0x80000000) {
    if (param_1 < (void *)0x16) {
      param_1 = (void *)0x16;
    }
  }
  else {
    param_1 = (void *)0x7fffffff;
  }
  _Dst = (void *)FUN_004010c0(this,(uint *)&param_1);
  *(void **)this = _Dst;
  *(uint *)((int)this + 0x10) = _Size;
  *(void **)((int)this + 0x14) = param_1;
  memcpy(_Dst,_Src,_Size);
  *(undefined1 *)((int)_Dst + _Size) = 0;
  return this;
}

