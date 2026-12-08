package crypto.picnic

import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Security
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Date
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.DefaultSignatureAlgorithmIdentifierFinder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider
import org.bouncycastle.pqc.jcajce.spec.PicnicParameterSpec
import org.bouncycastle.pqc.legacy.picnic.PicnicKeyGenerationParameters
import org.bouncycastle.pqc.legacy.picnic.PicnicKeyPairGenerator
import org.bouncycastle.pqc.legacy.picnic.PicnicParameters
import org.bouncycastle.pqc.legacy.picnic.PicnicPrivateKeyParameters
import org.bouncycastle.pqc.legacy.picnic.PicnicPublicKeyParameters
import org.bouncycastle.pqc.legacy.picnic.PicnicSigner

object PicnicSamples {
  private val message: Array[Byte] = "sample message".getBytes(StandardCharsets.UTF_8)

  def picnicWithJcaBouncyCastlePqcProvider(): Array[Byte] = {
    Security.addProvider(new BouncyCastlePQCProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("Picnic", "BCPQC")
    keyPairGenerator.initialize(PicnicParameterSpec.picnicl1fs, new SecureRandom())
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("Picnic", "BCPQC")
    signer.initSign(keyPair.getPrivate)
    signer.update(message)
    signer.sign()
  }

  def picnicWithJcaDigestSignature(): Boolean = {
    Security.addProvider(new BouncyCastlePQCProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("PICNIC", "BCPQC")
    keyPairGenerator.initialize(PicnicParameterSpec.fromName("picnic3l1"))
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("SHA3-512WITHPICNIC", "BCPQC")
    signer.initSign(keyPair.getPrivate)
    signer.update(message)
    val signature = signer.sign()

    val keyFactory = KeyFactory.getInstance("PICNIC", "BCPQC")
    val publicKey = keyFactory.generatePublic(new X509EncodedKeySpec(keyPair.getPublic.getEncoded))
    val verifier = Signature.getInstance("SHA3-512WITHPICNIC", "BCPQC")
    verifier.initVerify(publicKey)
    verifier.update(message)
    verifier.verify(signature)
  }

  def picnicWithJcaProviderInstance(): Array[Byte] = {
    val keyPairGenerator = KeyPairGenerator.getInstance("Picnic", new BouncyCastlePQCProvider())
    keyPairGenerator.initialize(PicnicParameterSpec.picnicl5full)
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("SHAKE256withPICNIC", new BouncyCastlePQCProvider())
    signer.initSign(keyPair.getPrivate)
    signer.update(message)
    signer.sign()
  }

  def picnicWithBouncyCastleLightweight(): Boolean = {
    val keyPairGenerator = new PicnicKeyPairGenerator()
    keyPairGenerator.init(new PicnicKeyGenerationParameters(new SecureRandom(), PicnicParameters.picnicl3ur))
    val keyPair = keyPairGenerator.generateKeyPair()

    val signer = new PicnicSigner()
    signer.init(true, keyPair.getPrivate.asInstanceOf[PicnicPrivateKeyParameters])
    val signature = signer.generateSignature(message)

    val encodedPublicKey = keyPair.getPublic.asInstanceOf[PicnicPublicKeyParameters].getEncoded
    val publicKey = new PicnicPublicKeyParameters(PicnicParameters.picnicl3ur, encodedPublicKey)
    val verifier = new PicnicSigner()
    verifier.init(false, publicKey)
    verifier.verifySignature(message, signature)
  }

  def picnicWithBouncyCastleCertificateSigner(): Array[Byte] = {
    Security.addProvider(new BouncyCastlePQCProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("Picnic", "BCPQC")
    keyPairGenerator.initialize(PicnicParameterSpec.picnic3l3)
    val keyPair = keyPairGenerator.generateKeyPair()
    val contentSigner = new JcaContentSignerBuilder("SHA512WITHPICNIC").setProvider("BCPQC").build(keyPair.getPrivate)
    val name = new X500Name("CN=Sample Picnic Certificate")
    val notBefore = new Date()
    val notAfter = new Date(notBefore.getTime + 365L * 24 * 60 * 60 * 1000)
    val certificate = new JcaX509v3CertificateBuilder(name, BigInteger.ONE, notBefore, notAfter, name, keyPair.getPublic)
      .build(contentSigner)
    certificate.getEncoded
  }

  def picnicWithBouncyCastleAlgorithmIdentifierFinder(): String = {
    val algorithmIdentifier = new DefaultSignatureAlgorithmIdentifierFinder().find("SHAKE256WITHPICNIC")
    algorithmIdentifier.getAlgorithm.getId
  }
}
