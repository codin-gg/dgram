import chaosFuzzSuite from './chaos.fuzz.js'
import codecsFuzzSuite from './codecs.fuzz.js'

export default function * fuzzSuite () {
  yield * chaosFuzzSuite()
  yield * codecsFuzzSuite()
}
