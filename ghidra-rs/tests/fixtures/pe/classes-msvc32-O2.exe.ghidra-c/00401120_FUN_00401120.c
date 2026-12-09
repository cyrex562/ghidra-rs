
undefined4 * __thiscall FUN_00401120(void *this,void *param_1,void *param_2)

{
  uint uVar1;
  code *pcVar2;
  void *_Size;
  void *_Dst;
  void *pvVar3;
  undefined1 *puVar4;
  void *pvVar5;
  size_t _Size_00;
  
  _Size = param_2;
  uVar1 = *(uint *)((int)this + 0x14);
  _Size_00 = *(size_t *)((int)this + 0x10);
  if (param_2 <= (void *)(uVar1 - _Size_00)) {
    *(size_t *)((int)this + 0x10) = (int)param_2 + _Size_00;
    pvVar3 = this;
    if (0xf < uVar1) {
      pvVar3 = *(void **)this;
    }
    memmove((void *)((int)pvVar3 + _Size_00),param_1,(size_t)param_2);
    *(undefined1 *)((int)((int)pvVar3 + _Size_00) + (int)_Size) = 0;
    return this;
  }
  if ((void *)(0x7fffffff - _Size_00) < param_2) {
                    /* WARNING: Subroutine does not return */
    FUN_004017b0();
  }
  param_2 = (void *)((int)param_2 + _Size_00 | 0xf);
  if (param_2 < (void *)0x80000000) {
    if (0x7fffffff - (uVar1 >> 1) < uVar1) {
      param_2 = (void *)0x7fffffff;
    }
    else {
      pvVar3 = (void *)((uVar1 >> 1) + uVar1);
      if (param_2 < pvVar3) {
        param_2 = pvVar3;
      }
    }
  }
  else {
    param_2 = (void *)0x7fffffff;
  }
  _Dst = (void *)FUN_004010c0(this,(uint *)&param_2);
  *(size_t *)((int)this + 0x10) = (int)_Size + _Size_00;
  *(void **)((int)this + 0x14) = param_2;
  param_2 = (void *)((int)_Dst + _Size_00);
  puVar4 = (undefined1 *)((int)param_2 + (int)_Size);
  pvVar3 = _Dst;
  if (0xf < uVar1) {
    pvVar3 = *(void **)this;
    memcpy(_Dst,pvVar3,_Size_00);
    memcpy(param_2,param_1,(size_t)_Size);
    *puVar4 = 0;
    pvVar5 = pvVar3;
    if ((uVar1 + 1 < 0x1000) ||
       (pvVar5 = *(void **)((int)pvVar3 + -4), (uint)((int)pvVar3 + (-4 - (int)pvVar5)) < 0x20)) {
      FUN_00402630(pvVar5);
      *(void **)this = _Dst;
      return this;
    }
    pcVar2 = (code *)swi(0x29);
    pvVar3 = (void *)(*pcVar2)();
  }
  memcpy(pvVar3,this,_Size_00);
  memcpy(param_2,param_1,(size_t)_Size);
  *puVar4 = 0;
  *(void **)this = _Dst;
  return this;
}

