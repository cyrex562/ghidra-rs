
/* (anonymous namespace)::itanium_demangle::PODSmallVector<(anonymous
   namespace)::itanium_demangle::Node*, 32ul>::push_back((anonymous
   namespace)::itanium_demangle::Node* const&) */

void __thiscall
(anonymous_namespace)::itanium_demangle::
PODSmallVector<(anonymous_namespace)::itanium_demangle::Node*,32ul>::push_back
          (PODSmallVector<(anonymous_namespace)::itanium_demangle::Node*,32ul> *this,Node **param_1)

{
  void *pvVar1;
  undefined8 *puVar2;
  size_t sVar3;
  PODSmallVector<(anonymous_namespace)::itanium_demangle::Node*,32ul> *pPVar4;
  
  puVar2 = *(undefined8 **)(this + 8);
  if (puVar2 == *(undefined8 **)(this + 0x10)) {
    pPVar4 = *(PODSmallVector<(anonymous_namespace)::itanium_demangle::Node*,32ul> **)this;
    sVar3 = (long)puVar2 - (long)pPVar4;
    if (pPVar4 == this + 0x18) {
      pvVar1 = _malloc(sVar3 * 2);
      if (pvVar1 == (void *)0x0) goto LAB_10000647c;
      _memmove(pvVar1,pPVar4,sVar3);
      *(void **)this = pvVar1;
    }
    else {
      pvVar1 = _realloc(pPVar4,sVar3 * 2);
      *(void **)this = pvVar1;
      if (pvVar1 == (void *)0x0) {
LAB_10000647c:
                    /* WARNING: Subroutine does not return */
        _abort();
      }
    }
    puVar2 = (undefined8 *)((long)pvVar1 + sVar3);
    *(void **)(this + 0x10) = (void *)((long)pvVar1 + ((long)sVar3 >> 2) * 8);
  }
  *puVar2 = *param_1;
  *(undefined8 **)(this + 8) = puVar2 + 1;
  return;
}

