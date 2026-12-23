
/* (anonymous namespace)::itanium_demangle::PODSmallVector<(anonymous
   namespace)::itanium_demangle::Node*, 32ul>::push_back((anonymous
   namespace)::itanium_demangle::Node* const&) */

void __thiscall
(anonymous_namespace)::itanium_demangle::
PODSmallVector<(anonymous_namespace)::itanium_demangle::Node*,32ul>::push_back
          (PODSmallVector<(anonymous_namespace)::itanium_demangle::Node*,32ul> *this,Node **param_1)

{
  PODSmallVector<(anonymous_namespace)::itanium_demangle::Node*,32ul> *pPVar1;
  Node *pNVar2;
  void *pvVar3;
  size_t sVar4;
  undefined8 *puVar5;
  
  puVar5 = *(undefined8 **)(this + 8);
  if (puVar5 == *(undefined8 **)(this + 0x10)) {
    pPVar1 = *(PODSmallVector<(anonymous_namespace)::itanium_demangle::Node*,32ul> **)this;
    sVar4 = (long)puVar5 - (long)pPVar1;
    if (pPVar1 == this + 0x18) {
      pvVar3 = _malloc(sVar4 * 2);
      if (pvVar3 == (void *)0x0) goto LAB_100006ba9;
      _memmove(pvVar3,pPVar1,sVar4);
      *(void **)this = pvVar3;
    }
    else {
      pvVar3 = _realloc(pPVar1,sVar4 * 2);
      *(void **)this = pvVar3;
      if (pvVar3 == (void *)0x0) {
LAB_100006ba9:
                    /* WARNING: Subroutine does not return */
        _abort();
      }
    }
    puVar5 = (undefined8 *)((long)pvVar3 + sVar4);
    *(void **)(this + 0x10) = (void *)((long)pvVar3 + ((long)sVar4 >> 2) * 8);
  }
  pNVar2 = *param_1;
  *(undefined8 **)(this + 8) = puVar5 + 1;
  *puVar5 = pNVar2;
  return;
}

