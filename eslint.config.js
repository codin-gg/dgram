import neostandard from 'neostandard'

export default [
  ...neostandard(),
  {
    rules: {
      'promise/param-names': ['error', { resolvePattern: '^_?(?:resolve)?$' }]
    }
  }
]
